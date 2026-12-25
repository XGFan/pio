package repo_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/store"
)

func TestUpdateUpstreamLatency_RoundTrip(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "lat", Host: "1.2.3.4", Port: 1080, Protocol: repo.ProtocolHTTP,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Fresh row: latency unset.
	u, err := repo.GetUpstream(ctx, db.DB, id)
	if err != nil {
		t.Fatal(err)
	}
	if u.LastLatencyMS != nil || u.LastLatencyAt != nil {
		t.Fatalf("fresh latency should be nil: ms=%v at=%v", u.LastLatencyMS, u.LastLatencyAt)
	}

	// A measured latency.
	at := time.Now().UTC().Truncate(time.Second)
	if err := repo.UpdateUpstreamLatency(ctx, db.DB, id, 123, at); err != nil {
		t.Fatal(err)
	}
	u, _ = repo.GetUpstream(ctx, db.DB, id)
	if u.LastLatencyMS == nil || *u.LastLatencyMS != 123 {
		t.Errorf("LastLatencyMS = %v, want 123", u.LastLatencyMS)
	}
	if u.LastLatencyAt == nil || !u.LastLatencyAt.Equal(at) {
		t.Errorf("LastLatencyAt = %v, want %v", u.LastLatencyAt, at)
	}

	// A failed probe is recorded as -1.
	if err := repo.UpdateUpstreamLatency(ctx, db.DB, id, -1, at); err != nil {
		t.Fatal(err)
	}
	u, _ = repo.GetUpstream(ctx, db.DB, id)
	if u.LastLatencyMS == nil || *u.LastLatencyMS != -1 {
		t.Errorf("LastLatencyMS = %v, want -1", u.LastLatencyMS)
	}
}

func TestUpdateUpstreamLatencyBatch_CommitAndRollback(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	var ids []string
	for i := range 3 {
		id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
			Name:     fmt.Sprintf("batch-%d", i),
			Host:     "1.2.3.4",
			Port:     1080 + i,
			Protocol: repo.ProtocolHTTP,
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	t.Run("empty batch is a no-op", func(t *testing.T) {
		if err := repo.UpdateUpstreamLatencyBatch(ctx, db.DB, nil, time.Now().UTC()); err != nil {
			t.Fatalf("empty batch err = %v", err)
		}
	})

	t.Run("canceled context writes nothing", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		err := repo.UpdateUpstreamLatencyBatch(cctx, db.DB, []repo.LatencyUpdate{
			{UpstreamID: ids[0], LatencyMS: 10},
			{UpstreamID: ids[1], LatencyMS: 20},
		}, time.Now().UTC())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		u, err := repo.GetUpstream(ctx, db.DB, ids[0])
		if err != nil {
			t.Fatal(err)
		}
		if u.LastLatencyMS != nil {
			t.Fatalf("row 0 latency = %d, want nil", *u.LastLatencyMS)
		}
	})

	t.Run("commits all rows in one batch", func(t *testing.T) {
		at := time.Now().UTC().Truncate(time.Second)
		updates := []repo.LatencyUpdate{
			{UpstreamID: ids[0], LatencyMS: 42},
			{UpstreamID: ids[1], LatencyMS: -1},
			{UpstreamID: ids[2], LatencyMS: 105},
		}
		if err := repo.UpdateUpstreamLatencyBatch(ctx, db.DB, updates, at); err != nil {
			t.Fatalf("UpdateUpstreamLatencyBatch: %v", err)
		}
		for _, want := range updates {
			u, err := repo.GetUpstream(ctx, db.DB, want.UpstreamID)
			if err != nil {
				t.Fatal(err)
			}
			if u.LastLatencyMS == nil || *u.LastLatencyMS != want.LatencyMS {
				t.Errorf("upstream %s LastLatencyMS = %v, want %d", want.UpstreamID, u.LastLatencyMS, want.LatencyMS)
			}
			if u.LastLatencyAt == nil || !u.LastLatencyAt.Equal(at) {
				t.Errorf("upstream %s LastLatencyAt = %v, want %v", want.UpstreamID, u.LastLatencyAt, at)
			}
		}
	})

	t.Run("rolls back all writes on mid-batch error", func(t *testing.T) {
		failID := ids[1]
		if _, err := db.DB.ExecContext(ctx, fmt.Sprintf(`
			CREATE TRIGGER fail_mid_batch
			BEFORE UPDATE ON upstream_proxies
			WHEN NEW.id = '%s'
			BEGIN
				SELECT RAISE(ABORT, 'injected mid-batch failure');
			END;
		`, failID)); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_, _ = db.DB.ExecContext(ctx, `DROP TRIGGER IF EXISTS fail_mid_batch`)
		}()

		later := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
		err := repo.UpdateUpstreamLatencyBatch(ctx, db.DB, []repo.LatencyUpdate{
			{UpstreamID: ids[0], LatencyMS: 999},
			{UpstreamID: ids[1], LatencyMS: 888},
			{UpstreamID: ids[2], LatencyMS: 777},
		}, later)
		if err == nil || !strings.Contains(err.Error(), failID) {
			t.Fatalf("err = %v, want error mentioning %s", err, failID)
		}

		// Row 0 was updated before the trigger fired on row 1; rollback must
		// restore row 0 to its prior committed value (42), not 999.
		u0, err := repo.GetUpstream(ctx, db.DB, ids[0])
		if err != nil {
			t.Fatal(err)
		}
		if u0.LastLatencyMS == nil || *u0.LastLatencyMS != 42 {
			t.Fatalf("row 0 LastLatencyMS = %v, want 42 (rolled back)", u0.LastLatencyMS)
		}
		u2, err := repo.GetUpstream(ctx, db.DB, ids[2])
		if err != nil {
			t.Fatal(err)
		}
		if u2.LastLatencyMS == nil || *u2.LastLatencyMS != 105 {
			t.Fatalf("row 2 LastLatencyMS = %v, want 105 (untouched)", u2.LastLatencyMS)
		}
	})
}

func TestGetResolvedUpstream(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	withAuthID, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "with-auth", Host: "10.0.0.1", Port: 1080, Protocol: repo.ProtocolSOCKS5,
		Username: "alice", Password: "secret-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	noAuthID, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "no-auth", Host: "10.0.0.2", Port: 3128, Protocol: repo.ProtocolHTTP,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("decrypts password when present", func(t *testing.T) {
		got, err := repo.GetResolvedUpstream(ctx, db.DB, mk, withAuthID)
		if err != nil {
			t.Fatalf("GetResolvedUpstream: %v", err)
		}
		if got.ID != withAuthID || got.Username != "alice" || got.Password != "secret-password" {
			t.Fatalf("got = %+v, want id=%s user=alice pass=secret-password", got, withAuthID)
		}
	})

	t.Run("skips decryption when password is empty", func(t *testing.T) {
		// Pass nil masterKey to prove decryption is skipped for empty ciphertext.
		got, err := repo.GetResolvedUpstream(ctx, db.DB, nil, noAuthID)
		if err != nil {
			t.Fatalf("GetResolvedUpstream(no-auth): %v", err)
		}
		if got.ID != noAuthID || got.Password != "" {
			t.Fatalf("got = %+v, want id=%s empty password", got, noAuthID)
		}
	})

	t.Run("missing id returns ErrNotFound", func(t *testing.T) {
		_, err := repo.GetResolvedUpstream(ctx, db.DB, mk, "nonexistent-id")
		if !errors.Is(err, repo.ErrNotFound) {
			t.Fatalf("err = %v, want ErrNotFound", err)
		}
	})

	t.Run("ListAllResolvedUpstreams reuses cipher across mixed rows", func(t *testing.T) {
		all, err := repo.ListAllResolvedUpstreams(ctx, db.DB, mk)
		if err != nil {
			t.Fatalf("ListAllResolvedUpstreams: %v", err)
		}
		if all[withAuthID].Password != "secret-password" {
			t.Errorf("with-auth password = %q, want secret-password", all[withAuthID].Password)
		}
		if all[noAuthID].Password != "" {
			t.Errorf("no-auth password = %q, want empty", all[noAuthID].Password)
		}
	})
}

func seedBenchmarkUpstreams(b *testing.B, n int) (*sql.DB, []byte, []string) {
	b.Helper()
	ctx := context.Background()
	path := filepath.Join(b.TempDir(), "bench.db")
	db, err := store.Open(ctx, path)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })

	mk := make([]byte, 32)
	for i := range mk {
		mk[i] = byte(i + 1)
	}
	ids := make([]string, 0, n)
	for i := range n {
		id, err := repo.InsertManualProxy(ctx, db, mk, repo.ManualProxyInput{
			Name:     fmt.Sprintf("bench-%04d", i),
			Host:     "10.0.0.1",
			Port:     10000 + i,
			Protocol: repo.ProtocolSOCKS5,
			Username: fmt.Sprintf("user-%04d", i),
			Password: fmt.Sprintf("pass-%04d-secret", i),
		})
		if err != nil {
			b.Fatal(err)
		}
		ids = append(ids, id)
	}
	return db, mk, ids
}

func BenchmarkPersistLatencySQLite(b *testing.B) {
	ctx := context.Background()
	for _, n := range []int{50, 200, 500} {
		b.Run(fmt.Sprintf("unbatched_N=%d", n), func(b *testing.B) {
			db, _, ids := seedBenchmarkUpstreams(b, n)
			now := time.Now().UTC()
			b.ResetTimer()
			for b.Loop() {
				for i, id := range ids {
					if err := repo.UpdateUpstreamLatency(ctx, db, id, i+1, now); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
		b.Run(fmt.Sprintf("batched_N=%d", n), func(b *testing.B) {
			db, _, ids := seedBenchmarkUpstreams(b, n)
			updates := make([]repo.LatencyUpdate, n)
			for i, id := range ids {
				updates[i] = repo.LatencyUpdate{UpstreamID: id, LatencyMS: i + 1}
			}
			now := time.Now().UTC()
			b.ResetTimer()
			for b.Loop() {
				if err := repo.UpdateUpstreamLatencyBatch(ctx, db, updates, now); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSingleUpstreamLookupDecrypt(b *testing.B) {
	ctx := context.Background()
	for _, n := range []int{100, 500} {
		b.Run(fmt.Sprintf("list_all_N=%d", n), func(b *testing.B) {
			db, mk, ids := seedBenchmarkUpstreams(b, n)
			target := ids[n/2]
			b.ResetTimer()
			for b.Loop() {
				ups, err := repo.ListAllResolvedUpstreams(ctx, db, mk)
				if err != nil {
					b.Fatal(err)
				}
				if _, ok := ups[target]; !ok {
					b.Fatal("target missing")
				}
			}
		})
		b.Run(fmt.Sprintf("get_single_N=%d", n), func(b *testing.B) {
			db, mk, ids := seedBenchmarkUpstreams(b, n)
			target := ids[n/2]
			b.ResetTimer()
			for b.Loop() {
				up, err := repo.GetResolvedUpstream(ctx, db, mk, target)
				if err != nil {
					b.Fatal(err)
				}
				if up.ID != target {
					b.Fatal("wrong target")
				}
			}
		})
	}
}

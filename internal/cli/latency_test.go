package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/guofan/pio/internal/latency"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/store"
)

func TestPersistLatency(t *testing.T) {
	failed := []latency.Result{{UpstreamID: repo.DefaultUpstreamID}}
	openDB := func(t *testing.T) *sql.DB {
		t.Helper()
		db, err := store.OpenInMemory(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if err := repo.EnsureDefaultUpstream(context.Background(), db); err != nil {
			t.Fatal(err)
		}
		return db
	}
	lastMS := func(t *testing.T, db *sql.DB, id string) sql.NullInt64 {
		t.Helper()
		var ms sql.NullInt64
		if err := db.QueryRow(`SELECT last_latency_ms FROM upstream_proxies WHERE id = ?`, id).Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return ms
	}
	insertManual := func(t *testing.T, db *sql.DB, name string) string {
		t.Helper()
		mk := make([]byte, 32)
		id, err := repo.InsertManualProxy(context.Background(), db, mk, repo.ManualProxyInput{
			Name: name, Host: "10.0.0.1", Port: 1080, Protocol: repo.ProtocolHTTP,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("failed probe is saved as -1", func(t *testing.T) {
		db := openDB(t)
		out, err := persistLatency(context.Background(), db, failed)
		if err != nil || len(out) != 1 || out[0].OK {
			t.Fatalf("persistLatency = (%+v, %v), want one failed result", out, err)
		}
		if ms := lastMS(t, db, repo.DefaultUpstreamID); !ms.Valid || ms.Int64 != -1 {
			t.Fatalf("last_latency_ms = %+v, want -1", ms)
		}
	})

	t.Run("batch commits multiple probe results atomically", func(t *testing.T) {
		db := openDB(t)
		idA := insertManual(t, db, "proxy-a")
		idB := insertManual(t, db, "proxy-b")

		results := []latency.Result{
			{UpstreamID: repo.DefaultUpstreamID, OK: true, LatencyMS: 12},
			{UpstreamID: idA, OK: false, LatencyMS: 0},
			{UpstreamID: idB, OK: true, LatencyMS: 87},
		}
		out, err := persistLatency(context.Background(), db, results)
		if err != nil {
			t.Fatalf("persistLatency: %v", err)
		}
		if len(out) != 3 || !out[0].OK || out[0].LatencyMS != 12 || out[1].OK || !out[2].OK || out[2].LatencyMS != 87 {
			t.Fatalf("unexpected api output: %+v", out)
		}
		if ms := lastMS(t, db, repo.DefaultUpstreamID); !ms.Valid || ms.Int64 != 12 {
			t.Fatalf("default last_latency_ms = %+v, want 12", ms)
		}
		if ms := lastMS(t, db, idA); !ms.Valid || ms.Int64 != -1 {
			t.Fatalf("proxy-a last_latency_ms = %+v, want -1", ms)
		}
		if ms := lastMS(t, db, idB); !ms.Valid || ms.Int64 != 87 {
			t.Fatalf("proxy-b last_latency_ms = %+v, want 87", ms)
		}
	})

	t.Run("mid-batch error rolls back all writes", func(t *testing.T) {
		db := openDB(t)
		idA := insertManual(t, db, "rollback-a")
		idB := insertManual(t, db, "rollback-b")

		if _, err := db.ExecContext(context.Background(), fmt.Sprintf(`
			CREATE TRIGGER fail_persist_mid_batch
			BEFORE UPDATE ON upstream_proxies
			WHEN NEW.id = '%s'
			BEGIN
				SELECT RAISE(ABORT, 'injected failure');
			END;
		`, idA)); err != nil {
			t.Fatal(err)
		}

		results := []latency.Result{
			{UpstreamID: repo.DefaultUpstreamID, OK: true, LatencyMS: 25},
			{UpstreamID: idA, OK: true, LatencyMS: 50},
			{UpstreamID: idB, OK: true, LatencyMS: 75},
		}
		if _, err := persistLatency(context.Background(), db, results); err == nil {
			t.Fatal("persistLatency succeeded despite trigger failure, want error")
		}
		for _, id := range []string{repo.DefaultUpstreamID, idA, idB} {
			if ms := lastMS(t, db, id); ms.Valid {
				t.Fatalf("upstream %s last_latency_ms = %d after rollback, want untouched", id, ms.Int64)
			}
		}
	})

	t.Run("timed-out batch fails without writing", func(t *testing.T) {
		db := openDB(t)
		ctx, cancel := context.WithTimeout(context.Background(), 0)
		defer cancel()
		if _, err := persistLatency(ctx, db, failed); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want DeadlineExceeded", err)
		}
		if ms := lastMS(t, db, repo.DefaultUpstreamID); ms.Valid {
			t.Fatalf("last_latency_ms = %d, want untouched", ms.Int64)
		}
	})

	t.Run("write failure is returned", func(t *testing.T) {
		db := openDB(t)
		_ = db.Close()
		if _, err := persistLatency(context.Background(), db, failed); err == nil {
			t.Fatal("persistLatency succeeded on a closed DB, want error")
		}
	})
}

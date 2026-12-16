package cli

import (
	"context"
	"database/sql"
	"errors"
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
	lastMS := func(t *testing.T, db *sql.DB) sql.NullInt64 {
		t.Helper()
		var ms sql.NullInt64
		if err := db.QueryRow(`SELECT last_latency_ms FROM upstream_proxies WHERE id = ?`, repo.DefaultUpstreamID).Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return ms
	}

	t.Run("failed probe is saved as -1", func(t *testing.T) {
		db := openDB(t)
		out, err := persistLatency(context.Background(), db, failed)
		if err != nil || len(out) != 1 || out[0].OK {
			t.Fatalf("persistLatency = (%+v, %v), want one failed result", out, err)
		}
		if ms := lastMS(t, db); !ms.Valid || ms.Int64 != -1 {
			t.Fatalf("last_latency_ms = %+v, want -1", ms)
		}
	})

	t.Run("timed-out batch fails without writing", func(t *testing.T) {
		db := openDB(t)
		ctx, cancel := context.WithTimeout(context.Background(), 0)
		defer cancel()
		if _, err := persistLatency(ctx, db, failed); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want DeadlineExceeded", err)
		}
		if ms := lastMS(t, db); ms.Valid {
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

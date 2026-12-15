package programapi

import (
	"testing"
	"time"

	"github.com/guofan/pio/internal/api"
)

func TestLatencyJobStoreRetention24Hours(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	store := newLatencyJobStore(func() time.Time { return now })

	id := store.create()
	store.markRunning(id)
	store.markSucceeded(id, []api.LatencyResult{{UpstreamID: "u1", OK: true, LatencyMS: 12}})

	// 23h59m later: still retained.
	now = now.Add(23*time.Hour + 59*time.Minute)
	if job, ok := store.get(id); !ok || job.ID != id {
		t.Fatalf("expected job retained before 24h, got ok=%v job=%+v", ok, job)
	}

	// At 24h: expired.
	now = now.Add(time.Minute)
	if _, ok := store.get(id); ok {
		t.Fatalf("expected job expired at 24h")
	}
}

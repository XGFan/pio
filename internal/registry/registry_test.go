package registry

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func registerCounted(r *ConnectionRegistry, user, upstream, rule, target string) (uint64, *atomic.Int64) {
	var cancels atomic.Int64
	id := r.Register(&ActiveConnection{
		Username:   user,
		UpstreamID: upstream,
		Rule:       rule,
		Target:     target,
		CancelFunc: func() { cancels.Add(1) },
	})
	return id, &cancels
}

func TestCloseMethodsRoutingVariants(t *testing.T) {
	t.Run("CloseByUserUpstream skips rule-routed", func(t *testing.T) {
		r := New()
		_, cDefault := registerCounted(r, "alice", "u1", "", "a.com:443")
		_, cRule := registerCounted(r, "alice", "u1", "*.b.com", "x.b.com:443")
		_, cOtherUp := registerCounted(r, "alice", "u2", "", "c.com:443")
		_, cUniv := registerCounted(r, "US-A-01", "u1", "", "d.com:443")

		if got := r.CloseByUserUpstream("alice", "u1"); got != 1 {
			t.Fatalf("CloseByUserUpstream = %d, want 1", got)
		}
		if cDefault.Load() != 1 {
			t.Errorf("default conn cancels = %d, want 1", cDefault.Load())
		}
		if cRule.Load() != 0 {
			t.Errorf("rule-routed conn cancels = %d, want 0", cRule.Load())
		}
		if cOtherUp.Load() != 0 {
			t.Errorf("other upstream conn cancels = %d, want 0", cOtherUp.Load())
		}
		if cUniv.Load() != 0 {
			t.Errorf("universal conn cancels = %d, want 0", cUniv.Load())
		}
	})

	t.Run("CloseByUpstream reaches default, rule-routed, and universal", func(t *testing.T) {
		r := New()
		_, cDefault := registerCounted(r, "alice", "u1", "", "a.com:443")
		_, cRule := registerCounted(r, "alice", "u1", "*.b.com", "x.b.com:443")
		_, cUniv := registerCounted(r, "US-A-01", "u1", "", "d.com:443")
		_, cOther := registerCounted(r, "bob", "u2", "", "e.com:443")

		if got := r.CloseByUpstream("u1"); got != 3 {
			t.Fatalf("CloseByUpstream(u1) = %d, want 3", got)
		}
		for name, c := range map[string]*atomic.Int64{
			"default":   cDefault,
			"rule":      cRule,
			"universal": cUniv,
		} {
			if c.Load() != 1 {
				t.Errorf("%s cancels = %d, want 1", name, c.Load())
			}
		}
		if cOther.Load() != 0 {
			t.Errorf("non-matching upstream cancels = %d, want 0", cOther.Load())
		}
	})

	t.Run("CloseByUsername reaches default, rule-routed, and universal", func(t *testing.T) {
		r := New()
		_, cDefault := registerCounted(r, "alice", "u1", "", "a.com:443")
		_, cRule := registerCounted(r, "alice", "u2", "*.b.com", "x.b.com:443")
		_, cUniv := registerCounted(r, "US-A-01", "u1", "", "d.com:443")
		_, cOther := registerCounted(r, "bob", "u1", "", "e.com:443")

		if got := r.CloseByUsername("alice"); got != 2 {
			t.Fatalf("CloseByUsername(alice) = %d, want 2", got)
		}
		if cDefault.Load() != 1 || cRule.Load() != 1 {
			t.Errorf("alice cancels = (%d, %d), want (1, 1)", cDefault.Load(), cRule.Load())
		}
		if cUniv.Load() != 0 || cOther.Load() != 0 {
			t.Errorf("non-alice cancels = (%d, %d), want (0, 0)", cUniv.Load(), cOther.Load())
		}

		if got := r.CloseByUsername("US-A-01"); got != 1 {
			t.Fatalf("CloseByUsername(US-A-01) = %d, want 1", got)
		}
		if cUniv.Load() != 1 {
			t.Errorf("universal cancels = %d, want 1", cUniv.Load())
		}
		if got := r.CloseByUsername("nobody"); got != 0 {
			t.Errorf("CloseByUsername(nobody) = %d, want 0", got)
		}
	})

	t.Run("CloseWhere filters only username connections", func(t *testing.T) {
		r := New()
		_, cMatchDefault := registerCounted(r, "alice", "u1", "", "match.example.com:443")
		_, cMatchRule := registerCounted(r, "alice", "u2", "*.example.com", "match.example.com:443")
		_, cSkipAlice := registerCounted(r, "alice", "u1", "", "keep.org:443")
		_, cOtherUser := registerCounted(r, "bob", "u1", "", "match.example.com:443")
		_, cUniv := registerCounted(r, "US-A-01", "u1", "", "match.example.com:443")

		got := r.CloseWhere("alice", func(s Snapshot) bool {
			return s.Target == "match.example.com:443"
		})
		if got != 2 {
			t.Fatalf("CloseWhere(alice) = %d, want 2", got)
		}
		if cMatchDefault.Load() != 1 || cMatchRule.Load() != 1 {
			t.Errorf("matched alice cancels = (%d, %d), want (1, 1)", cMatchDefault.Load(), cMatchRule.Load())
		}
		if cSkipAlice.Load() != 0 || cOtherUser.Load() != 0 || cUniv.Load() != 0 {
			t.Errorf("unmatched cancels = (%d, %d, %d), want (0, 0, 0)", cSkipAlice.Load(), cOtherUser.Load(), cUniv.Load())
		}
	})

	t.Run("CloseAll cancels every connection exactly once", func(t *testing.T) {
		r := New()
		var counters []*atomic.Int64
		_, c1 := registerCounted(r, "alice", "u1", "", "a.com:443")
		_, c2 := registerCounted(r, "alice", "u1", "*.b.com", "x.b.com:443")
		_, c3 := registerCounted(r, "US-A-01", "u2", "", "c.com:443")
		_, c4 := registerCounted(r, "bob", "u2", "", "d.com:443")
		counters = append(counters, c1, c2, c3, c4)

		if got := r.CloseAll(); got != 4 {
			t.Fatalf("CloseAll() = %d, want 4", got)
		}
		for i, c := range counters {
			if c.Load() != 1 {
				t.Errorf("conn[%d] cancels = %d, want 1", i, c.Load())
			}
		}

		empty := New()
		if got := empty.CloseAll(); got != 0 {
			t.Errorf("empty.CloseAll() = %d, want 0", got)
		}
	})
}

func TestDeregisterCleanupAndCompaction(t *testing.T) {
	r := New()

	// Register default, rule-routed, and universal connections, then deregister all.
	id1, _ := registerCounted(r, "alice", "u1", "", "a.com:443")
	id2, _ := registerCounted(r, "alice", "u1", "*.b.com", "x.b.com:443")
	id3, _ := registerCounted(r, "US-A-01", "u2", "", "c.com:443")

	r.Deregister(id1)
	r.Deregister(id2)
	r.Deregister(id3)
	// Double deregister is a safe no-op.
	r.Deregister(id1)

	r.mu.RLock()
	if len(r.conns) != 0 {
		t.Errorf("conns len = %d, want 0", len(r.conns))
	}
	if len(r.byKey) != 0 {
		t.Errorf("byKey len = %d, want 0", len(r.byKey))
	}
	if len(r.byUpstream) != 0 {
		t.Errorf("byUpstream len = %d, want 0", len(r.byUpstream))
	}
	if len(r.byUsername) != 0 {
		t.Errorf("byUsername len = %d, want 0", len(r.byUsername))
	}
	if len(r.orderedIDs) != 0 {
		t.Errorf("orderedIDs len = %d, want 0", len(r.orderedIDs))
	}
	r.mu.RUnlock()

	// Pin one long-lived connection at the head while churning 3,000 connections
	// behind it to trigger in-place compaction (len > 1024 && len > 2*len(conns)).
	anchorID, _ := registerCounted(r, "anchor", "u0", "", "anchor.com:443")
	for i := 0; i < 3000; i++ {
		id, _ := registerCounted(r, fmt.Sprintf("u%d", i%50), fmt.Sprintf("up%d", i%10), "", "churn.com:443")
		r.Deregister(id)
	}

	r.mu.RLock()
	if len(r.conns) != 1 {
		t.Errorf("conns len after churn = %d, want 1", len(r.conns))
	}
	if len(r.byKey) != 1 || len(r.byUpstream) != 1 || len(r.byUsername) != 1 {
		t.Errorf("index sizes after churn = (byKey=%d, byUpstream=%d, byUsername=%d), want (1, 1, 1)",
			len(r.byKey), len(r.byUpstream), len(r.byUsername))
	}
	if len(r.orderedIDs) > 1024 {
		t.Errorf("orderedIDs not compacted: len = %d, want <= 1024", len(r.orderedIDs))
	}
	r.mu.RUnlock()

	// Deregistering the anchor trims everything down to 0.
	r.Deregister(anchorID)
	r.mu.RLock()
	if len(r.orderedIDs) != 0 || len(r.conns) != 0 || len(r.byKey) != 0 || len(r.byUpstream) != 0 || len(r.byUsername) != 0 {
		t.Errorf("registry not fully empty after anchor deregister: conns=%d orderedIDs=%d byKey=%d byUpstream=%d byUsername=%d",
			len(r.conns), len(r.orderedIDs), len(r.byKey), len(r.byUpstream), len(r.byUsername))
	}
	r.mu.RUnlock()
}

func TestCloseWherePredicateRunsOffLock(t *testing.T) {
	r := New()
	_, c1 := registerCounted(r, "alice", "u1", "", "a.com:443")

	done := make(chan int, 1)
	go func() {
		closed := r.CloseWhere("alice", func(s Snapshot) bool {
			// If CloseWhere held r.mu.RLock(), Register and Deregister
			// (which acquire r.mu.Lock()) would deadlock here.
			tmpID := r.Register(&ActiveConnection{
				Username:   "bob",
				UpstreamID: "u2",
				CancelFunc: func() {},
			})
			r.Deregister(tmpID)
			return s.Target == "a.com:443"
		})
		done <- closed
	}()

	select {
	case got := <-done:
		if got != 1 {
			t.Fatalf("CloseWhere = %d, want 1", got)
		}
		if c1.Load() != 1 {
			t.Errorf("c1 cancels = %d, want 1", c1.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseWhere deadlocked while predicate called Register/Deregister")
	}
}

func TestSnapshotPage(t *testing.T) {
	t.Run("empty registry and non-positive limit", func(t *testing.T) {
		r := New()
		items, hasMore := r.SnapshotPage(0, 10)
		if len(items) != 0 || hasMore {
			t.Fatalf("empty SnapshotPage = (%d, %v), want (0, false)", len(items), hasMore)
		}

		registerCounted(r, "alice", "u1", "", "a.com:443")
		for _, lim := range []int{0, -1, -100} {
			items, hasMore := r.SnapshotPage(0, lim)
			if len(items) != 0 || hasMore {
				t.Errorf("SnapshotPage(0, %d) = (%d, %v), want (0, false)", lim, len(items), hasMore)
			}
		}
	})

	t.Run("ascending IDs, page boundaries, and deregistered cursors", func(t *testing.T) {
		r := New()
		ids := make([]uint64, 6)
		for i := range ids {
			ids[i], _ = registerCounted(r, "alice", "u1", "", fmt.Sprintf("h%d.com:443", i))
		}

		// Deregister IDs[1] (interior tombstone) and IDs[5] (trailing tombstone).
		r.Deregister(ids[1])
		r.Deregister(ids[5])
		// Live IDs are: ids[0], ids[2], ids[3], ids[4].

		// Page 1: limit 2 -> ids[0], ids[2], hasMore=true
		p1, more1 := r.SnapshotPage(0, 2)
		if !more1 || len(p1) != 2 || p1[0].ID != ids[0] || p1[1].ID != ids[2] {
			t.Fatalf("page 1 = (%+v, %v), want [%d, %d], true", p1, more1, ids[0], ids[2])
		}

		// Deregister the cursor itself (ids[2]) before requesting page 2.
		r.Deregister(ids[2])

		// Page 2 with deregistered cursor ids[2], limit 2 -> ids[3], ids[4], hasMore=false
		// (ids[5] is a trailing tombstone so hasMore must be false).
		p2, more2 := r.SnapshotPage(ids[2], 2)
		if more2 || len(p2) != 2 || p2[0].ID != ids[3] || p2[1].ID != ids[4] {
			t.Fatalf("page 2 = (%+v, %v), want [%d, %d], false", p2, more2, ids[3], ids[4])
		}

		// Page 3 past the last ID -> empty, hasMore=false.
		p3, more3 := r.SnapshotPage(ids[4], 2)
		if more3 || len(p3) != 0 {
			t.Fatalf("page 3 = (%+v, %v), want [], false", p3, more3)
		}

		// Cursor larger than any ever-registered ID -> empty, hasMore=false.
		p4, more4 := r.SnapshotPage(999999, 2)
		if more4 || len(p4) != 0 {
			t.Fatalf("page 4 = (%+v, %v), want [], false", p4, more4)
		}
	})

	t.Run("compacted deregistered cursor", func(t *testing.T) {
		r := New()
		firstID, _ := registerCounted(r, "alice", "u1", "", "first.com:443")
		secondID, _ := registerCounted(r, "alice", "u1", "", "second.com:443")
		thirdID, _ := registerCounted(r, "alice", "u1", "", "third.com:443")

		// Deregistering firstID trims it out of orderedIDs completely.
		r.Deregister(firstID)
		items, hasMore := r.SnapshotPage(firstID, 10)
		if hasMore || len(items) != 2 || items[0].ID != secondID || items[1].ID != thirdID {
			t.Fatalf("SnapshotPage(trimmed firstID) = (%+v, %v), want [%d, %d], false",
				items, hasMore, secondID, thirdID)
		}
	})

	t.Run("concurrent register assigns strictly ascending orderedIDs", func(t *testing.T) {
		r := New()
		const workers = 8
		const perWorker = 50
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func(w int) {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					_, cancel := context.WithCancel(context.Background())
					r.Register(&ActiveConnection{
						Username:   fmt.Sprintf("user-%d", w),
						UpstreamID: "u1",
						CancelFunc: cancel,
					})
				}
			}(w)
		}
		wg.Wait()

		var afterID uint64
		seen := 0
		for {
			page, hasMore := r.SnapshotPage(afterID, 37)
			for _, s := range page {
				if s.ID <= afterID {
					t.Fatalf("non-ascending ID %d after %d", s.ID, afterID)
				}
				afterID = s.ID
				seen++
			}
			if !hasMore {
				break
			}
		}
		if seen != workers*perWorker {
			t.Fatalf("paginated %d connections, want %d", seen, workers*perWorker)
		}
	})
}

package registry

import (
	"context"
	"testing"
	"time"
)

func TestCloseWhere(t *testing.T) {
	r := New()
	register := func(user, target string) context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		r.Register(&ActiveConnection{
			Username:   user,
			UpstreamID: "u1",
			Protocol:   "http",
			Target:     target,
			CancelFunc: cancel,
		})
		return ctx
	}

	ctxMatch := register("alice", "a.example.com:443")
	ctxKeep := register("alice", "other.example.org:443")
	ctxOtherUser := register("bob", "a.example.com:443")

	closed := r.CloseWhere("alice", func(s Snapshot) bool {
		return s.Target == "a.example.com:443"
	})
	if closed != 1 {
		t.Fatalf("CloseWhere = %d; want 1", closed)
	}
	if ctxMatch.Err() == nil {
		t.Error("matching alice connection was not cancelled")
	}
	if ctxKeep.Err() != nil {
		t.Error("non-matching alice connection was cancelled")
	}
	if ctxOtherUser.Err() != nil {
		t.Error("bob connection was cancelled")
	}
}

// TestCloseWhereReleasesRLockBeforePredicate verifies that CloseWhere does not
// hold r.mu.RLock() while invoking pred: acquiring the write lock inside pred
// via Register/Deregister would deadlock if RLock were still held.
func TestCloseWhereReleasesRLockBeforePredicate(t *testing.T) {
	r := New()
	ctx, cancel := context.WithCancel(context.Background())
	r.Register(&ActiveConnection{
		Username:   "alice",
		UpstreamID: "u1",
		Protocol:   "http",
		Target:     "example.com:443",
		CancelFunc: cancel,
	})

	done := make(chan int, 1)
	go func() {
		closed := r.CloseWhere("alice", func(s Snapshot) bool {
			// Both Register and Deregister acquire r.mu.Lock().
			id := r.Register(&ActiveConnection{
				Username:   "charlie",
				UpstreamID: "u2",
				Protocol:   "socks5",
				Target:     "concurrent.example.com:443",
				CancelFunc: func() {},
			})
			r.Deregister(id)
			return s.Target == "example.com:443"
		})
		done <- closed
	}()

	select {
	case closed := <-done:
		if closed != 1 {
			t.Fatalf("CloseWhere = %d; want 1", closed)
		}
		if ctx.Err() == nil {
			t.Error("matched connection was not cancelled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseWhere deadlocked: r.mu.RLock() was still held during predicate evaluation")
	}
}

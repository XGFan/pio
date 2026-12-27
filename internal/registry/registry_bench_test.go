package registry

import (
	"fmt"
	"sync/atomic"
	"testing"
)

func populateRegistry(n, numUpstreams, numUsers int) (*ConnectionRegistry, *atomic.Int64) {
	r := New()
	var cancels atomic.Int64
	cancelFn := func() { cancels.Add(1) }
	for i := 0; i < n; i++ {
		rule := ""
		if i%3 == 0 {
			rule = "*.example.com"
		}
		r.Register(&ActiveConnection{
			Username:   fmt.Sprintf("user-%04d", i%numUsers),
			UpstreamID: fmt.Sprintf("up-%04d", i%numUpstreams),
			ClientAddr: "127.0.0.1:50000",
			Protocol:   "http",
			Target:     "example.com:443",
			Rule:       rule,
			CancelFunc: cancelFn,
		})
	}
	return r, &cancels
}

func BenchmarkCloseAll(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("C=%d", n), func(b *testing.B) {
			r, cancels := populateRegistry(n, 50, 50)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				cancels.Store(0)
				got := r.CloseAll()
				if got != n || cancels.Load() != int64(n) {
					b.Fatalf("CloseAll = %d (cancels=%d), want %d", got, cancels.Load(), n)
				}
			}
		})
	}
}

func BenchmarkCloseByUpstream(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("C=%d", n), func(b *testing.B) {
			// Target upstream owns exactly 10 connections regardless of total C.
			r, _ := populateRegistry(n-10, 100, 100)
			for i := 0; i < 10; i++ {
				r.Register(&ActiveConnection{
					Username:   fmt.Sprintf("target-user-%d", i),
					UpstreamID: "target-up",
					CancelFunc: func() {},
				})
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got := r.CloseByUpstream("target-up"); got != 10 {
					b.Fatalf("CloseByUpstream = %d, want 10", got)
				}
			}
		})
	}
}

func BenchmarkCloseByUsername(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("C=%d", n), func(b *testing.B) {
			// Target user owns exactly 10 connections regardless of total C.
			r, _ := populateRegistry(n-10, 100, 100)
			for i := 0; i < 10; i++ {
				r.Register(&ActiveConnection{
					Username:   "target-user",
					UpstreamID: fmt.Sprintf("up-%04d", i),
					CancelFunc: func() {},
				})
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got := r.CloseByUsername("target-user"); got != 10 {
					b.Fatalf("CloseByUsername = %d, want 10", got)
				}
			}
		})
	}
}

func BenchmarkCloseWhere(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("C=%d", n), func(b *testing.B) {
			// Target user owns 10 connections (5 matching) regardless of total C.
			r, _ := populateRegistry(n-10, 100, 100)
			for i := 0; i < 10; i++ {
				target := "keep.example.org:443"
				if i < 5 {
					target = "close.example.com:443"
				}
				r.Register(&ActiveConnection{
					Username:   "target-user",
					UpstreamID: fmt.Sprintf("up-%04d", i),
					Target:     target,
					CancelFunc: func() {},
				})
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got := r.CloseWhere("target-user", func(s Snapshot) bool {
					return s.Target == "close.example.com:443"
				})
				if got != 5 {
					b.Fatalf("CloseWhere = %d, want 5", got)
				}
			}
		})
	}
}

func BenchmarkSnapshotPage(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("C=%d/limit=50", n), func(b *testing.B) {
			r, _ := populateRegistry(n, 50, 50)
			afterID := uint64(n / 2)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				items, hasMore := r.SnapshotPage(afterID, 50)
				if len(items) != 50 || !hasMore {
					b.Fatalf("SnapshotPage = (%d, %v), want (50, true)", len(items), hasMore)
				}
			}
		})
	}
}

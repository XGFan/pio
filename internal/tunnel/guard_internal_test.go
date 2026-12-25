package tunnel

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every address on this host's interfaces — loopback and, where present,
// the host's own LAN/pod IPs — must be refused: a dial to any of them stays
// on this host and reaches its listeners without crossing network policy.
func TestRefuseLoopback_LocalInterfaceAddrs(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, ia := range addrs {
		n, ok := ia.(*net.IPNet)
		if !ok {
			continue
		}
		a, ok := netip.AddrFromSlice(n.IP)
		if !ok || a.Is6() && a.IsLinkLocalUnicast() {
			continue // zone-scoped; not dialable without a zone
		}
		dst := netip.AddrPortFrom(a.Unmap(), 9090).String()
		if err := refuseLoopback("tcp", dst, nil); !errors.Is(err, ErrLoopbackDirect) {
			t.Errorf("refuseLoopback(%s) = %v; want ErrLoopbackDirect", dst, err)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no interface addresses found")
	}
	// A zoned IPv6 literal of a local address is still local.
	if err := refuseLoopback("tcp", "[::1%lo0]:9090", nil); !errors.Is(err, ErrLoopbackDirect) {
		t.Errorf("refuseLoopback(zoned ::1) = %v; want ErrLoopbackDirect", err)
	}
	if err := refuseLoopback("tcp", "192.0.2.1:443", nil); err != nil { // TEST-NET-1, never local
		t.Errorf("refuseLoopback(192.0.2.1) = %v; want nil", err)
	}
}

func ipNetAddr(ipStr string) net.Addr {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		panic("invalid IP: " + ipStr)
	}
	mask := net.CIDRMask(32, 32)
	if ip.To4() == nil {
		mask = net.CIDRMask(128, 128)
	}
	return &net.IPNet{IP: ip, Mask: mask}
}

func TestLocalAddrCache_CacheHitReuseAndNormalization(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var calls atomic.Int32
	cache := newLocalAddrCache(5*time.Second, func() time.Time { return now }, func() ([]net.Addr, error) {
		calls.Add(1)
		return []net.Addr{
			ipNetAddr("10.20.30.40"),
			&net.IPNet{IP: net.ParseIP("::ffff:10.20.30.41"), Mask: net.CIDRMask(128, 128)},
			&net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0"},
		}, nil
	})

	for range 10 {
		if !cache.contains(netip.MustParseAddr("10.20.30.40")) {
			t.Fatal("expected 10.20.30.40 to be local")
		}
		if !cache.contains(netip.MustParseAddr("10.20.30.41")) {
			t.Fatal("expected unmapped 10.20.30.41 to be local")
		}
		if !cache.contains(netip.MustParseAddr("fe80::1")) {
			t.Fatal("expected fe80::1 (zone stripped) to be local")
		}
		if cache.contains(netip.MustParseAddr("192.0.2.1")) {
			t.Fatal("expected 192.0.2.1 to be non-local")
		}
		now = now.Add(400 * time.Millisecond)
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("fetch calls within TTL = %d; want 1", got)
	}
}

func TestLocalAddrCache_TTLRefreshOnIPChange(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	current := []net.Addr{ipNetAddr("10.0.0.10")}
	var calls atomic.Int32

	cache := newLocalAddrCache(5*time.Second, func() time.Time { return now }, func() ([]net.Addr, error) {
		calls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		return append([]net.Addr(nil), current...), nil
	})

	if !cache.contains(netip.MustParseAddr("10.0.0.10")) {
		t.Fatal("expected initial local IP 10.0.0.10 to match")
	}
	if cache.contains(netip.MustParseAddr("10.0.0.20")) {
		t.Fatal("expected 10.0.0.20 to be non-local before interface change")
	}

	// Simulate DHCP/interface update before TTL expires.
	mu.Lock()
	current = []net.Addr{ipNetAddr("10.0.0.20")}
	mu.Unlock()

	now = now.Add(4 * time.Second)
	if !cache.contains(netip.MustParseAddr("10.0.0.10")) {
		t.Fatal("expected cached snapshot to remain active before TTL")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("fetch calls before TTL = %d; want 1", got)
	}

	// Advance past TTL: cache refreshes and picks up the new interface IP.
	now = now.Add(time.Second)
	if !cache.contains(netip.MustParseAddr("10.0.0.20")) {
		t.Fatal("expected newly assigned local IP 10.0.0.20 to be refused after TTL")
	}
	if cache.contains(netip.MustParseAddr("10.0.0.10")) {
		t.Fatal("expected removed IP 10.0.0.10 to no longer be local after TTL")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("fetch calls after TTL = %d; want 2", got)
	}
}

func TestLocalAddrCache_FailClosedAndAutoRecover(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var fail atomic.Bool
	fail.Store(true)
	var calls atomic.Int32

	cache := newLocalAddrCache(5*time.Second, func() time.Time { return now }, func() ([]net.Addr, error) {
		calls.Add(1)
		if fail.Load() {
			return nil, errors.New("netlink unavailable")
		}
		return []net.Addr{ipNetAddr("10.0.0.10")}, nil
	})

	// Initial failure must fail closed.
	if !cache.contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("expected fail-closed true when provider errors")
	}

	// Once provider recovers, next call retries immediately and succeeds.
	fail.Store(false)
	if cache.contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("expected recovery on next call after transient error")
	}
	if !cache.contains(netip.MustParseAddr("10.0.0.10")) {
		t.Fatal("expected 10.0.0.10 to be local after recovery")
	}

	// After TTL expires, a subsequent failure must clear the stale snapshot and fail closed.
	now = now.Add(5 * time.Second)
	fail.Store(true)
	if !cache.contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("expected fail-closed true when refresh errors after TTL")
	}

	// And recover automatically once the provider succeeds again.
	fail.Store(false)
	if cache.contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("expected automatic recovery after post-TTL error")
	}
	if got := calls.Load(); got != 4 {
		t.Fatalf("fetch calls = %d; want 4", got)
	}
}

func TestLocalAddrCache_SingleFlightConcurrentRefresh(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	cache := newLocalAddrCache(5*time.Second, func() time.Time { return now }, func() ([]net.Addr, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return []net.Addr{ipNetAddr("10.1.2.3")}, nil
	})

	const workers = 32
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			if !cache.contains(netip.MustParseAddr("10.1.2.3")) {
				t.Error("expected 10.1.2.3 to be local")
			}
			if cache.contains(netip.MustParseAddr("192.0.2.1")) {
				t.Error("expected 192.0.2.1 to be non-local")
			}
		}()
	}

	<-started
	time.Sleep(10 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("concurrent initial refresh invoked fetch %d times; want 1", got)
	}
}

func TestRefuseLoopback_CachesInterfaceAddrsWithinTTL(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var calls atomic.Int32

	prev := defaultLocalAddrs
	defaultLocalAddrs = newLocalAddrCache(5*time.Second, func() time.Time { return now }, func() ([]net.Addr, error) {
		calls.Add(1)
		return []net.Addr{
			ipNetAddr("10.42.0.5"),
			ipNetAddr("fe80::42"),
		}, nil
	})
	t.Cleanup(func() { defaultLocalAddrs = prev })

	// Repeated refuseLoopback calls within TTL must invoke the fetcher at most once.
	for range 20 {
		if err := refuseLoopback("tcp", "192.0.2.1:443", nil); err != nil {
			t.Fatalf("refuseLoopback(192.0.2.1:443) = %v; want nil", err)
		}
		if err := refuseLoopback("tcp", "10.42.0.5:9090", nil); !errors.Is(err, ErrLoopbackDirect) {
			t.Fatalf("refuseLoopback(10.42.0.5:9090) = %v; want ErrLoopbackDirect", err)
		}
		if err := refuseLoopback("tcp", "[::ffff:10.42.0.5]:9090", nil); !errors.Is(err, ErrLoopbackDirect) {
			t.Fatalf("refuseLoopback([::ffff:10.42.0.5]:9090) = %v; want ErrLoopbackDirect", err)
		}
		if err := refuseLoopback("tcp", "[fe80::42%eth0]:9090", nil); !errors.Is(err, ErrLoopbackDirect) {
			t.Fatalf("refuseLoopback([fe80::42%%eth0]:9090) = %v; want ErrLoopbackDirect", err)
		}
		if err := refuseLoopback("tcp", "127.0.0.1:9090", nil); !errors.Is(err, ErrLoopbackDirect) {
			t.Fatalf("refuseLoopback(127.0.0.1:9090) = %v; want ErrLoopbackDirect", err)
		}
		if err := refuseLoopback("tcp", "0.0.0.0:9090", nil); !errors.Is(err, ErrLoopbackDirect) {
			t.Fatalf("refuseLoopback(0.0.0.0:9090) = %v; want ErrLoopbackDirect", err)
		}
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("refuseLoopback invoked interface-address fetcher %d times within TTL; want 1", got)
	}
}

func BenchmarkRefuseLoopbackExternalSerial(b *testing.B) {
	// Warm the cache before timing.
	if err := refuseLoopback("tcp", "192.0.2.1:443", nil); err != nil {
		b.Fatalf("warm refuseLoopback: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := refuseLoopback("tcp", "192.0.2.1:443", nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRefuseLoopbackExternalParallel(b *testing.B) {
	// Warm the cache before timing.
	if err := refuseLoopback("tcp", "192.0.2.1:443", nil); err != nil {
		b.Fatalf("warm refuseLoopback: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := refuseLoopback("tcp", "192.0.2.1:443", nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}

package tunnel

import (
	"errors"
	"net"
	"net/netip"
	"testing"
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

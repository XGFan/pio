package listener

import (
	"context"
	"net/netip"
	"sync"
	"testing"
)

func TestParseUDPPortRange(t *testing.T) {
	ok := map[string][2]int{"": {0, 0}, "40000-40099": {40000, 40099}, " 5000 ": {5000, 5000}, "1-65535": {1, 65535}}
	for in, want := range ok {
		lo, hi, err := ParseUDPPortRange(in)
		if err != nil || lo != want[0] || hi != want[1] {
			t.Errorf("ParseUDPPortRange(%q) = %d, %d, %v; want %d, %d", in, lo, hi, err, want[0], want[1])
		}
	}
	for _, in := range []string{"0-10", "10-5", "1-70000", "abc", "1-", "-5"} {
		if _, _, err := ParseUDPPortRange(in); err == nil {
			t.Errorf("ParseUDPPortRange(%q) accepted, want error", in)
		}
	}
}

func TestValidateAdvertiseHost(t *testing.T) {
	for _, ok := range []string{"", "203.0.113.5", "2001:db8::1", "pio.example.com"} {
		if err := ValidateAdvertiseHost(ok); err != nil {
			t.Errorf("ValidateAdvertiseHost(%q) = %v, want ok", ok, err)
		}
	}
	for _, bad := range []string{"1.2.3.4:5000", "pio.example.com:8080", "http://x", string(make([]byte, 256))} {
		if err := ValidateAdvertiseHost(bad); err == nil {
			t.Errorf("ValidateAdvertiseHost(%.20q) accepted, want error", bad)
		}
	}
}

// newTestPool builds a relay pool of n sockets with no network behind it: the
// routing tables are what these tests exercise.
func newTestPool(n int) *relayPool {
	p := newRelayPool()
	for i := range n {
		p.addSock(&relaySock{port: 40000 + i})
	}
	return p
}

func newTestAssoc(ip string) (*udpAssoc, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	return &udpAssoc{clientIP: netip.MustParseAddr(ip), end: cancel}, ctx
}

var (
	srcA = netip.MustParseAddrPort("10.0.0.5:50000")
	srcB = netip.MustParseAddrPort("10.0.0.5:50001")
)

func TestRelay_PendingLocksOntoFirstSender(t *testing.T) {
	p := newTestPool(1)
	a, _ := newTestAssoc("10.0.0.5")
	if !p.assignPending(a) {
		t.Fatal("assignPending failed on an empty pool")
	}
	s := a.sock
	if got := p.route(s, srcA); got != a {
		t.Fatal("first datagram did not claim the pending association")
	}
	if got := p.route(s, srcB); got != nil {
		t.Fatal("a second source of the same IP reached the locked association")
	}
}

// A datagram left over from an ended association must not be taken as the
// first datagram of the next pending association of the same client IP.
func TestRelay_EndedSourceIsTombstoned(t *testing.T) {
	p := newTestPool(1)
	old, _ := newTestAssoc("10.0.0.5")
	p.assignPending(old)
	s := old.sock
	p.route(s, srcA)
	p.detach(old)

	next, _ := newTestAssoc("10.0.0.5")
	if !p.assignPending(next) {
		t.Fatal("assignPending failed")
	}
	if got := p.route(s, srcA); got != nil {
		t.Fatal("a stray from the ended association's source claimed the new association")
	}
	if got := p.route(s, srcB); got != next {
		t.Fatal("the new association's own first datagram was not routed to it")
	}
}

func TestRelay_DeclaredSourceNeedsNoClaim(t *testing.T) {
	p := newTestPool(1)
	a, _ := newTestAssoc("10.0.0.5")
	a.declared = srcA
	p.bindDeclared(a)
	if got := p.route(a.sock, srcA); got != a {
		t.Fatal("declared source not routed to its association")
	}
	if got := p.route(a.sock, srcB); got != nil {
		t.Fatal("an undeclared source of the same IP reached a declared association")
	}
}

// Declaring a source another association holds takes it over: the old one
// ends and may no longer send replies to that source.
func TestRelay_DeclarationTakesOverAndEvicts(t *testing.T) {
	p := newTestPool(2)
	old, oldCtx := newTestAssoc("10.0.0.5")
	p.assignPending(old)
	p.route(old.sock, srcA) // old now holds srcA on its socket

	nu, _ := newTestAssoc("10.0.0.5")
	nu.declared = srcA
	p.bindDeclared(nu)

	if oldCtx.Err() == nil {
		t.Fatal("the association that lost its source was not ended")
	}
	if old.claimed() {
		t.Fatal("the evicted association still has a reply target")
	}
	for _, s := range p.socks {
		if got := p.route(s, srcA); got != nil && got != nu {
			t.Fatal("srcA still routes to the evicted association")
		}
	}
	if got := p.route(nu.sock, srcA); got != nu {
		t.Fatal("srcA does not route to the new owner")
	}
	p.detach(old) // must not disturb the new owner's entry
	if got := p.route(nu.sock, srcA); got != nu {
		t.Fatal("detaching the evicted association removed the new owner's entry")
	}
}

func TestRelay_DeclarationClearsTombstone(t *testing.T) {
	p := newTestPool(1)
	old, _ := newTestAssoc("10.0.0.5")
	old.declared = srcA
	p.bindDeclared(old)
	p.detach(old) // srcA tombstoned

	nu, _ := newTestAssoc("10.0.0.5")
	nu.declared = srcA // the client reuses the port, and says so
	p.bindDeclared(nu)
	if got := p.route(nu.sock, srcA); got != nu {
		t.Fatal("a declared source stayed blocked by an old tombstone")
	}
}

// A source owned on one socket must never be claimable on another: leftovers
// of a taken-over association arriving at its old relay port are dropped, not
// handed to a pending association there.
func TestRelay_SourceOwnedElsewhereIsNotClaimable(t *testing.T) {
	p := newTestPool(2)
	a, _ := newTestAssoc("10.0.0.5")
	a.declared = srcA
	p.bindDeclared(a)
	other := p.socks[0]
	if other == a.sock {
		other = p.socks[1]
	}
	pend, _ := newTestAssoc("10.0.0.5")
	p.mu.Lock()
	p.pending[other][pend.clientIP] = pend
	pend.sock = other
	p.mu.Unlock()

	if got := p.route(other, srcA); got != nil {
		t.Fatal("a pending association claimed a source owned on another socket")
	}
	if got := p.route(other, srcB); got != pend {
		t.Fatal("the pending association's own first datagram was not routed to it")
	}
}

// Concurrent declarations of one source leave exactly one owner, and every
// other declarer ended without a reply target.
func TestRelay_ConcurrentDeclarationsLeaveOneOwner(t *testing.T) {
	p := newTestPool(4)
	const n = 50
	assocs := make([]*udpAssoc, n)
	ctxs := make([]context.Context, n)
	for i := range assocs {
		assocs[i], ctxs[i] = newTestAssoc("10.0.0.5")
		assocs[i].declared = srcA
	}
	var wg sync.WaitGroup
	for _, a := range assocs {
		wg.Add(1)
		go func() { defer wg.Done(); p.bindDeclared(a) }()
	}
	wg.Wait()

	owner := p.owners[srcA]
	live := 0
	for i, a := range assocs {
		if ctxs[i].Err() == nil {
			live++
			if a != owner {
				t.Error("an association that does not own the source is still live")
			}
		} else if a.claimed() {
			t.Error("an ended association still has a reply target")
		}
	}
	if live != 1 {
		t.Fatalf("%d live associations for one source, want 1", live)
	}
}

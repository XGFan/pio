package listener

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/tunnel"
)

// UDPConfig controls the shared UDP relay sockets of UDP ASSOCIATE.
type UDPConfig struct {
	// PortMin..PortMax (inclusive) is the relay port pool, shared by all
	// associations. Both zero means one port: the mixed port's own number, on
	// UDP. Expose exactly these ports (UDP) wherever the proxy port is exposed.
	PortMin, PortMax int
	// AdvertiseHost, when non-empty, is put in the UDP ASSOCIATE reply
	// (BND.ADDR) instead of the address the client reached us on. Needed behind
	// NAT or k8s, where that local address is not routable for the client —
	// and many clients (sing-box among them) send to BND.ADDR as given. An IP
	// literal or a hostname.
	AdvertiseHost string
}

// ParseUDPPortRange parses "min-max" (or a single port) into a range for
// UDPConfig. An empty string yields 0, 0: the mixed port's number alone.
func ParseUDPPortRange(s string) (lo, hi int, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, nil
	}
	a, b, found := strings.Cut(s, "-")
	if !found {
		b = a
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(a))
	hi, err2 := strconv.Atoi(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("invalid UDP port range %q (want e.g. 20000-20015)", s)
	}
	return lo, hi, nil
}

// ValidateAdvertiseHost checks a UDPConfig.AdvertiseHost value: empty, an IP
// literal, or a hostname that fits a SOCKS5 domain address (no port).
func ValidateAdvertiseHost(h string) error {
	if h == "" {
		return nil
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	if len(h) > 255 || strings.ContainsAny(h, ":/ ") {
		return fmt.Errorf("invalid UDP advertise host %q (want an IP or a hostname, without port)", h)
	}
	return nil
}

// Relay tuning. Vars so tests can shorten them; tests that do must not run in
// parallel.
var (
	// pendingWait bounds how long a new undeclared association waits for a
	// relay port on which its client IP has no other unclaimed association.
	pendingWait = 5 * time.Second
	// claimTimeout ends an undeclared association that never sends: it would
	// otherwise hold its port's pending slot for that client IP indefinitely.
	claimTimeout = 15 * time.Second
	// tombstoneTTL is how long datagrams from an ended association's source
	// address are dropped rather than left for another association to claim.
	tombstoneTTL = 60 * time.Second
)

// udpInQueue is how many client datagrams an association buffers on their way
// upstream. Beyond it datagrams are dropped, as on a congested link: one slow
// association must never stall the shared relay socket for the others.
const udpInQueue = 64

// The UDP relay is a small pool of shared sockets rather than one socket per
// association, so a deployment exposes a handful of UDP ports however many
// associations are open. A datagram is routed by (relay socket, source
// address), and must never reach an association other than its own: the
// association decides the upstream, i.e. the identity traffic leaves with.
//
// Ownership of a source address is pool-wide: at most one association owns a
// given source, on one socket. A datagram from a source owned on another
// socket is dropped, never offered to a pending association there.
//
// Declared associations. RFC 1928 has the client name, in the UDP ASSOCIATE
// request, the address it will send from. When that names the control
// connection's own IP and a port, the association owns exactly that source
// from the start: routing is unambiguous, and a port carries any number of
// declared associations. A later association declaring the same source takes
// it over and ends the earlier one: only one client socket can hold that
// address, so the newest declaration is the truth. What address-based routing
// cannot tell apart: datagrams the earlier owner left in flight on the same
// relay socket reach the new owner; and a client that opens a new association
// from a reused port *without* declaring it, while the old one is still open,
// has its datagrams delivered to the old one.
//
// Undeclared associations (most clients send 0.0.0.0:0 or a similar
// placeholder with port 0) are pending until their first datagram, then own
// its source. A pending association is found by (relay socket, client IP), and
// no two of one client IP are pending on the same socket. That is still not
// fully unambiguous — while one is pending, an unknown source of that IP is
// taken as its first datagram, which is wrong if it is in fact a stray: a
// client whose NAT mapping changed mid-association, or a socket reusing the
// port of one whose control connection has not closed yet. Two guards narrow
// it: an ended association's source is tombstoned for tombstoneTTL, so its
// leftover datagrams are dropped; and an association that receives nothing
// ends after claimTimeout. Clients that need the guarantee must declare.

// udpHub owns the relay pools of one listener, one pool per local IP the
// clients connected to (so replies leave from the address the client sent to).
// Pools stay bound for the listener's lifetime, so their ports are never left
// for another socket to take; close releases them when the listener stops.
type udpHub struct {
	mu     sync.Mutex
	pools  map[string]*relayPool
	closed bool
}

// relayPool's routing tables are all guarded by mu, one lock for the pool, so
// that ownership changes (claim, declaration, takeover, end) are atomic across
// sockets. Lock order: mu, then an association's peerMu; changedMu is a leaf.
type relayPool struct {
	socks []*relaySock
	wg    sync.WaitGroup

	mu      sync.Mutex
	owners  map[netip.AddrPort]*udpAssoc // source → its association (pool-wide)
	pending map[*relaySock]map[netip.Addr]*udpAssoc
	tombs   map[netip.AddrPort]time.Time // source → end of its tombstone

	changedMu sync.Mutex
	changed   chan struct{} // closed (and replaced) whenever a pending slot frees
}

type relaySock struct {
	pc   *net.UDPConn
	port int
	pool *relayPool
}

type udpAssoc struct {
	clientIP netip.Addr
	declared netip.AddrPort // valid for a declared association
	sock     *relaySock
	in       chan []byte
	end      context.CancelFunc
	got      atomic.Bool // a datagram has been routed to it

	key netip.AddrPort // the source it owns; guarded by pool.mu

	peerMu sync.Mutex
	peer   netip.AddrPort // where replies go; zeroed when evicted
}

func newRelayPool() *relayPool {
	return &relayPool{
		owners:  map[netip.AddrPort]*udpAssoc{},
		pending: map[*relaySock]map[netip.Addr]*udpAssoc{},
		tombs:   map[netip.AddrPort]time.Time{},
		changed: make(chan struct{}),
	}
}

func (p *relayPool) addSock(s *relaySock) {
	s.pool = p
	p.socks = append(p.socks, s)
	p.pending[s] = map[netip.Addr]*udpAssoc{}
}

func (a *udpAssoc) setPeer(p netip.AddrPort) {
	a.peerMu.Lock()
	a.peer = p
	a.peerMu.Unlock()
}

func (a *udpAssoc) claimed() bool {
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	return a.peer.IsValid()
}

// acquire returns the pool for ip, binding its sockets on first use. Ports that
// cannot be bound are skipped and logged; it fails only if none can be.
func (h *udpHub) acquire(ip net.IP, zone string, ports []int, log *slog.Logger) (*relayPool, error) {
	key := ip.String()
	if zone != "" {
		key += "%" + zone
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errors.New("listener is closing")
	}
	if p := h.pools[key]; p != nil {
		return p, nil
	}
	p := newRelayPool()
	var lastErr error
	for _, port := range ports {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: port, Zone: zone})
		if err != nil {
			lastErr = err
			log.Warn("socks5 udp relay port unavailable", "addr", net.JoinHostPort(key, strconv.Itoa(port)), "err", err)
			continue
		}
		s := &relaySock{pc: pc, port: pc.LocalAddr().(*net.UDPAddr).Port}
		p.addSock(s)
		p.wg.Add(1)
		go func() { defer p.wg.Done(); s.serve() }()
	}
	if len(p.socks) == 0 {
		return nil, fmt.Errorf("no UDP relay port could be bound on %s: %w", key, lastErr)
	}
	if h.pools == nil {
		h.pools = map[string]*relayPool{}
	}
	h.pools[key] = p
	return p, nil
}

// close releases every pool. Call once no association can still be running
// (after the listener's handlers have returned).
func (h *udpHub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for _, p := range h.pools {
		for _, s := range p.socks {
			_ = s.pc.Close()
		}
		p.wg.Wait()
	}
	h.pools = nil
}

func (p *relayPool) waitCh() <-chan struct{} {
	p.changedMu.Lock()
	defer p.changedMu.Unlock()
	return p.changed
}

func (p *relayPool) notify() {
	p.changedMu.Lock()
	close(p.changed)
	p.changed = make(chan struct{})
	p.changedMu.Unlock()
}

// bindDeclared makes a the owner of its declared source, taking it over from
// whichever association held it. The previous owner loses its reply target in
// the same critical section, then ends.
func (p *relayPool) bindDeclared(a *udpAssoc) {
	src := a.declared
	p.mu.Lock()
	old := p.owners[src]
	if old != nil {
		old.key = netip.AddrPort{}
		old.setPeer(netip.AddrPort{})
	}
	a.sock = p.socks[rand.IntN(len(p.socks))]
	a.key = src
	a.setPeer(src)
	p.owners[src] = a
	delete(p.tombs, src) // the new owner's own datagrams must get through
	p.mu.Unlock()
	if old != nil {
		old.end()
	}
}

// assignPending puts a on a socket where its client IP has no pending association.
func (p *relayPool) assignPending(a *udpAssoc) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	start := rand.IntN(len(p.socks)) // spread load across the pool
	for i := range p.socks {
		s := p.socks[(start+i)%len(p.socks)]
		if p.pending[s][a.clientIP] == nil {
			p.pending[s][a.clientIP] = a
			a.sock = s
			return true
		}
	}
	return false
}

// detach removes a from the routing tables, tombstoning the source it owned.
func (p *relayPool) detach(a *udpAssoc) {
	p.mu.Lock()
	freed := false
	if a.sock != nil && p.pending[a.sock][a.clientIP] == a {
		delete(p.pending[a.sock], a.clientIP)
		freed = true
	}
	now := time.Now()
	if a.key.IsValid() && p.owners[a.key] == a {
		delete(p.owners, a.key)
		p.tombs[a.key] = now.Add(tombstoneTTL)
	}
	for src, until := range p.tombs {
		if now.After(until) {
			delete(p.tombs, src)
		}
	}
	p.mu.Unlock()
	if freed {
		p.notify()
	}
}

// route finds the association a datagram from `from`, received on s, belongs
// to, letting a pending association on s claim an unowned source.
func (p *relayPool) route(s *relaySock, from netip.AddrPort) *udpAssoc {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a := p.owners[from]; a != nil {
		if a.sock == s {
			return a
		}
		return nil // owned on another socket: never claimable here
	}
	if until, ok := p.tombs[from]; ok {
		if time.Now().Before(until) {
			return nil
		}
		delete(p.tombs, from)
	}
	a := p.pending[s][from.Addr()]
	if a == nil {
		return nil
	}
	delete(p.pending[s], from.Addr())
	p.owners[from] = a
	a.key = from
	a.setPeer(from)
	p.notify()
	return a
}

// serve reads client datagrams and hands each to its association.
func (s *relaySock) serve() {
	buf := make([]byte, tunnel.MaxUDPDatagram)
	for {
		n, from, err := s.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // e.g. an ICMP error surfaced on the socket; not fatal
		}
		// Validate before routing, so a stray malformed packet from another
		// process on the client's host cannot claim a pending association.
		if _, _, _, err := tunnel.ParseUDPHeader(buf[:n]); err != nil {
			continue
		}
		a := s.pool.route(s, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
		if a == nil {
			continue
		}
		a.got.Store(true)
		select {
		case a.in <- append([]byte(nil), buf[:n]...):
		default: // queue full: drop
		}
	}
}

// handleUDPAssociate serves one UDP association (RFC 1928 §7). It lives exactly
// as long as the client's TCP control connection, the upstream association,
// and ctx (cancelled by hot-switch teardown); whichever ends first ends it.
//
// hint is the request's DST.ADDR:DST.PORT. It declares the client's source
// (see above) only when it names the control connection's own IP and a port;
// anything else — a placeholder such as 0.0.0.0:0, or an address that is not
// the client's own, such as a destination — leaves the association undeclared. Either way datagrams are accepted only
// from the control connection's IP.
func (p *SOCKS5Proxy) handleUDPAssociate(ctx context.Context, conn net.Conn, upstream *model.UpstreamProxy, upstreamPwd, hint string) {
	local, ok1 := conn.LocalAddr().(*net.TCPAddr)
	clientAddr, ok2 := conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		writeReply(conn, repGeneralFailure)
		_ = conn.Close()
		return
	}
	clientIP, _ := netip.AddrFromSlice(clientAddr.IP)
	clientIP = clientIP.Unmap().WithZone(clientAddr.Zone)
	var declared netip.AddrPort
	if hs, ps, err := net.SplitHostPort(hint); err == nil {
		h, herr := netip.ParseAddr(hs)
		port, perr := strconv.Atoi(ps)
		// The hint carries no zone; compare without the client's (link-local).
		if herr == nil && perr == nil && port != 0 && h.Unmap() == clientIP.WithZone("") {
			declared = netip.AddrPortFrom(clientIP, uint16(port))
		}
	}

	up, err := p.mgr.AssociateUDP(ctx, upstream, upstreamPwd)
	if err != nil {
		writeReply(conn, repGeneralFailure)
		_ = conn.Close()
		p.log.Warn("socks5 udp associate failed", "upstream", upstream.ID, "err", err)
		return
	}
	defer up.Close()

	// Without a configured range the pool is the mixed port's own number, on UDP.
	ports := []int{local.Port}
	if p.udp.PortMin != 0 {
		ports = ports[:0]
		for port := p.udp.PortMin; port <= p.udp.PortMax; port++ {
			ports = append(ports, port)
		}
	}
	pool, err := p.hub.acquire(local.IP, local.Zone, ports, p.log)
	if err != nil {
		writeReply(conn, repGeneralFailure)
		_ = conn.Close()
		p.log.Warn("socks5 udp relay bind failed", "err", err)
		return
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a := &udpAssoc{clientIP: clientIP, declared: declared, in: make(chan []byte, udpInQueue), end: cancel}
	if declared.IsValid() {
		pool.bindDeclared(a)
	} else if !p.waitPending(ctx, pool, a) {
		writeReply(conn, repGeneralFailure)
		_ = conn.Close()
		p.log.Warn("socks5 udp relay: every port has an unclaimed association from this client",
			"client", clientIP, "ports", len(pool.socks))
		return
	}
	defer pool.detach(a)

	bndHost := p.udp.AdvertiseHost
	if bndHost == "" {
		bndHost = local.IP.String()
	}
	if err := writeReplyAddr(conn, repSucceeded, bndHost, a.sock.port); err != nil {
		_ = conn.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { // teardown: unblocks every loop below
		defer wg.Done()
		<-ctx.Done()
		_ = conn.Close()
		_ = up.Close()
	}()
	go func() { // control connection: carries nothing, ends the association on close
		defer wg.Done()
		defer cancel()
		_, _ = io.Copy(io.Discard, conn)
	}()
	go func() { // upstream → client
		defer wg.Done()
		defer cancel()
		buf := make([]byte, tunnel.MaxUDPDatagram)
		for {
			n, err := up.ReadDatagram(buf)
			if err != nil {
				return
			}
			// Under peerMu so an eviction cannot interleave: once a has lost
			// its source, nothing more goes out to it on a's behalf.
			a.peerMu.Lock()
			if a.peer.IsValid() && ctx.Err() == nil {
				_, _ = a.sock.pc.WriteToUDPAddrPort(buf[:n], a.peer)
			}
			a.peerMu.Unlock()
		}
	}()

	// client → upstream. An association that receives nothing within
	// claimTimeout ends: undeclared, it would hold a pending slot for its
	// client IP; declared, it most likely named a source it never sends from,
	// and would otherwise be a silent black hole.
	claimTimer := time.NewTimer(claimTimeout)
	defer claimTimer.Stop()
	claimDeadline := claimTimer.C
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case <-claimDeadline:
			if !a.got.Load() {
				p.log.Warn("socks5 udp association received nothing; closing it",
					"client", clientIP, "declared", declared.IsValid())
				done = true
			}
		case b := <-a.in:
			if ctx.Err() != nil {
				done = true
			} else if err := up.WriteDatagram(b); err != nil {
				done = true
			}
		}
	}
	cancel()
	wg.Wait()
}

// waitPending assigns an undeclared association a pending slot, waiting (up to
// pendingWait) for one to free when every socket has an unclaimed association
// of the same client IP.
func (p *SOCKS5Proxy) waitPending(ctx context.Context, pool *relayPool, a *udpAssoc) bool {
	timer := time.NewTimer(pendingWait)
	defer timer.Stop()
	for {
		changed := pool.waitCh() // taken before trying, so no wake-up is missed
		if pool.assignPending(a) {
			return true
		}
		select {
		case <-changed:
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// writeReplyAddr emits a reply carrying BND.ADDR = host (IP literal or domain)
// and BND.PORT = port.
func writeReplyAddr(conn net.Conn, rep byte, host string, port int) error {
	b := []byte{socksVer, rep, 0x00}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b = append(b, atypIPv4)
		} else {
			b = append(b, atypIPv6)
		}
		b = append(b, ip.AsSlice()...)
	} else {
		if len(host) > 255 {
			return fmt.Errorf("socks5: advertise host too long")
		}
		b = append(b, atypDomain, byte(len(host)))
		b = append(b, host...)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(port))
	_, err := conn.Write(b)
	return err
}

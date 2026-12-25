// Package tunnel resolves a (username, password) pair to an upstream proxy,
// dials the upstream's CONNECT endpoint, and bridges the duplex stream.
//
// Phase 2 wires Acquire + DialHTTPUpstream + Bridge against a routing.Core
// that was hydrated at boot. Hot-switch teardown (Phase 4) re-uses the
// per-mapping CancelGroup carried in ResolvedUser.
package tunnel

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
)

// Sentinel errors returned by Acquire. HTTP listener maps these to 407/502;
// SOCKS5 maps to RFC1929 0x01 / SOCKS reply 0x01.
var (
	ErrUnknownUser    = errors.New("tunnel: unknown user")
	ErrBadPassword    = errors.New("tunnel: bad password")
	ErrBrokenMapping  = errors.New("tunnel: mapping broken")
	ErrUpstreamDial   = errors.New("tunnel: upstream dial failed")
	ErrUpstreamAuth   = errors.New("tunnel: upstream rejected our credentials")
	// ErrLoopbackDirect: the built-in default upstream refuses to dial the
	// daemon's own loopback (or the unspecified address). Without this, a
	// client of the proxy — e.g. any web page in a browser behind a bound
	// listener — could reach pio's unauthenticated loopback admin API.
	ErrLoopbackDirect = errors.New("tunnel: default upstream refuses loopback destinations")
)

// Manager is the tunnel facade the listeners call into.
type Manager struct {
	core   *routing.Core
	dialer *net.Dialer
	// directDialer backs the built-in default upstream only. It carries the
	// loopback guard; upstream proxies on loopback (a local Clash, test
	// mocks) still dial through dialer.
	directDialer *net.Dialer
	dialTimeout  time.Duration
}

// New wires a Manager.
func New(core *routing.Core) *Manager {
	return &Manager{
		core:         core,
		dialer:       &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		directDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: refuseLoopback},
		dialTimeout:  10 * time.Second,
	}
}

// SetAllowLoopbackDirect lifts the default upstream's loopback guard. Tests
// whose targets listen on 127.0.0.1 use it; call it before serving traffic.
func (m *Manager) SetAllowLoopbackDirect(allow bool) {
	if allow {
		m.directDialer.Control = nil
	} else {
		m.directDialer.Control = refuseLoopback
	}
}

// refuseLoopback is a net.Dialer Control hook. It sees the address actually
// being dialled (after DNS), so a hostname resolving to 127.0.0.1 — or, by
// rebinding, to one of this host's own addresses — is refused as well;
// IPv4-mapped IPv6 is unmapped first. The host's own interface addresses
// count as loopback: a dial to them stays on this host and reaches the same
// listeners (e.g. the web panel on 0.0.0.0) without crossing any network
// policy.
func refuseLoopback(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return ErrLoopbackDirect
	}
	a := ap.Addr().Unmap().WithZone("") // interface addrs carry no zone
	if a.IsLoopback() || a.IsUnspecified() || isLocalAddr(a) {
		return ErrLoopbackDirect
	}
	return nil
}

const localAddrCacheTTL = 5 * time.Second

type localAddrSnapshot struct {
	addrs     map[netip.Addr]struct{}
	expiresAt time.Time
}

// localAddrCache caches the host's interface addresses in an immutable map
// behind an atomic pointer, refreshing on demand after ttl expires. It starts
// no background goroutines and fails closed if fetching interface addresses
// returns an error.
type localAddrCache struct {
	ttl   time.Duration
	now   func() time.Time
	fetch func() ([]net.Addr, error)

	snap atomic.Pointer[localAddrSnapshot]
	mu   sync.Mutex
}

func newLocalAddrCache(ttl time.Duration, now func() time.Time, fetch func() ([]net.Addr, error)) *localAddrCache {
	if now == nil {
		now = time.Now
	}
	if fetch == nil {
		fetch = net.InterfaceAddrs
	}
	return &localAddrCache{
		ttl:   ttl,
		now:   now,
		fetch: fetch,
	}
}

func (c *localAddrCache) contains(a netip.Addr) bool {
	snap := c.snap.Load()
	if snap == nil || !c.now().Before(snap.expiresAt) {
		snap = c.refresh()
		if snap == nil {
			return true // can't tell: refuse rather than risk dialling ourselves
		}
	}
	_, ok := snap.addrs[a]
	return ok
}

func (c *localAddrCache) refresh() *localAddrSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	if snap := c.snap.Load(); snap != nil && c.now().Before(snap.expiresAt) {
		return snap
	}

	addrs, err := c.fetch()
	if err != nil {
		// Clear any expired snapshot and do not cache the failure so the next
		// dial retries and recovers automatically once the host recovers.
		c.snap.Store(nil)
		return nil
	}

	set := make(map[netip.Addr]struct{}, len(addrs))
	for _, ia := range addrs {
		var ip net.IP
		switch v := ia.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if la, ok := netip.AddrFromSlice(ip); ok {
			set[la.Unmap().WithZone("")] = struct{}{}
		}
	}

	snap := &localAddrSnapshot{
		addrs:     set,
		expiresAt: c.now().Add(c.ttl),
	}
	c.snap.Store(snap)
	return snap
}

var defaultLocalAddrs = newLocalAddrCache(localAddrCacheTTL, time.Now, net.InterfaceAddrs)

// isLocalAddr reports whether a is assigned to one of this host's interfaces,
// served from a TTL-bounded atomic snapshot of net.InterfaceAddrs.
func isLocalAddr(a netip.Addr) bool {
	return defaultLocalAddrs.contains(a)
}

// Route is what authentication yields: the client's default upstream plus,
// for a local user, that user's domain rules. Pick the upstream for a given
// target with For once the target is known (SOCKS5 authenticates before it
// names the target, so the two steps are separate).
type Route struct {
	// Upstream / UpstreamPwd / CancelGroup are the default route: the user's
	// mapping, or the display-name route on the universal-password path.
	Upstream    *model.UpstreamProxy
	UpstreamPwd string
	CancelGroup *routing.CancelGroup
	// user is set on the per-user path only; display-name routes have no rules.
	user *routing.ResolvedUser
}

// Hop is the upstream chosen for one target.
type Hop struct {
	Upstream    *model.UpstreamProxy
	UpstreamPwd string
	// Parent is the context the connection derives from. Default-route
	// connections hang off the mapping's CancelGroup, so remapping the user
	// tears them down; rule-routed connections don't, because remapping the
	// default doesn't change their route. Rule edits and upstream edits close
	// those through the connection registry instead.
	Parent context.Context
	// Rule is the matched rule domain, or "" for the default route.
	Rule string
}

// For picks the upstream for target ("host:port"). A matching rule wins over
// the default route; a matching rule whose upstream is gone is an error, not
// a fallback to the default.
func (r *Route) For(target string) (Hop, error) {
	if r.user != nil {
		if rule := r.user.MatchRule(routing.TargetHost(target)); rule != nil {
			if rule.Broken || rule.Upstream == nil {
				return Hop{}, ErrBrokenMapping
			}
			return Hop{Upstream: rule.Upstream, UpstreamPwd: rule.UpstreamPwd, Parent: context.Background(), Rule: rule.Domain}, nil
		}
	}
	return r.Default(), nil
}

// Stale reports whether hop, chosen from r for target, no longer matches the
// current routing state: the user's rules or mapping changed (or the user is
// gone) between authentication and the connection being registered. Listeners
// call it right after registering, which closes the window in which a rule
// change's sweep of the registry runs before the connection is in it.
// Display-name routes have no rules and are never stale here.
func (m *Manager) Stale(r *Route, hop Hop, target string) bool {
	if r.user == nil {
		return false
	}
	state := m.core.Snapshot()
	if state == nil {
		return true
	}
	u, ok := state.Users[r.user.Username]
	if !ok {
		return true
	}
	id, rule, ok := u.RouteFor(routing.TargetHost(target))
	return !ok || id != hop.Upstream.ID || rule != hop.Rule
}

// Default is the route's default hop, for commands that never consult rules
// (SOCKS5 BIND and UDP ASSOCIATE).
func (r *Route) Default() Hop {
	return Hop{Upstream: r.Upstream, UpstreamPwd: r.UpstreamPwd, Parent: r.CancelGroup.Context()}
}

// Acquire resolves (username, password) against the current routing
// snapshot and returns the default route: the upstream proxy, its decrypted
// password, and the per-mapping CancelGroup. Listeners use AcquireRoute,
// which also carries the user's domain rules.
func (m *Manager) Acquire(ctx context.Context, username, password string) (*model.UpstreamProxy, string, *routing.CancelGroup, error) {
	r, err := m.AcquireRoute(ctx, username, password)
	if err != nil {
		return nil, "", nil, err
	}
	return r.Upstream, r.UpstreamPwd, r.CancelGroup, nil
}

// AcquireRoute resolves (username, password) against the current routing
// snapshot.
//
// Two auth paths, in precedence order:
//
//  1. Per-user: username is a local_users row and password matches that
//     user's own password. This is the historical 1:1 mapping and always
//     wins when the credential pair is an exact match. The route carries
//     the user's domain rules.
//  2. Universal: a daemon-wide universal proxy password is configured and
//     password matches it; username is then treated as an upstream display
//     name and resolved directly. This lets one credential reach any proxy
//     by name without a dedicated user per proxy.
//
// All password comparisons are constant-time. The snapshot is captured once
// at the start via routing.Core.Snapshot(); no lock is held afterwards.
func (m *Manager) AcquireRoute(_ context.Context, username, password string) (*Route, error) {
	state := m.core.Snapshot()
	if state == nil {
		return nil, errors.New("tunnel: routing state not hydrated")
	}

	// Path 1: per-user exact credential match.
	u, isUser := state.Users[username]
	if isUser && subtle.ConstantTimeCompare([]byte(u.PasswordPlain), []byte(password)) == 1 {
		return userRoute(u)
	}

	// Path 2: universal password → route by upstream display name. Reached
	// when no per-user exact match applied (unknown username, OR a known
	// username whose own password didn't match — the supplied secret may be
	// the universal password and the username a proxy display name).
	if state.UniversalPwd != "" &&
		subtle.ConstantTimeCompare([]byte(state.UniversalPwd), []byte(password)) == 1 {
		route, ok := state.ByDisplayName[username]
		if !ok {
			// Either no proxy has this display name, or the name is ambiguous
			// (shared by multiple upstreams) and was deliberately dropped from
			// the index. Treat as unknown so the deny-list can throttle
			// display-name probing.
			return nil, ErrUnknownUser
		}
		if route.Upstream == nil {
			return nil, ErrBrokenMapping
		}
		return &Route{Upstream: route.Upstream, UpstreamPwd: route.UpstreamPwd, CancelGroup: route.CancelGroup}, nil
	}

	// Neither path matched: classify the failure for the listener/deny-list.
	if isUser {
		return nil, ErrBadPassword
	}
	return nil, ErrUnknownUser
}

// AcquireBound resolves a local user without a password. It serves bound
// listeners, whose port itself names the user (see PIO_BOUND_LISTENERS);
// who may reach such a port is the network's job, not pio's.
func (m *Manager) AcquireBound(username string) (*Route, error) {
	state := m.core.Snapshot()
	if state == nil {
		return nil, errors.New("tunnel: routing state not hydrated")
	}
	u, ok := state.Users[username]
	if !ok {
		return nil, ErrUnknownUser
	}
	return userRoute(u)
}

func userRoute(u *routing.ResolvedUser) (*Route, error) {
	if u.Broken || u.Upstream == nil {
		return nil, ErrBrokenMapping
	}
	return &Route{Upstream: u.Upstream, UpstreamPwd: u.UpstreamPwd, CancelGroup: u.CancelGroup, user: u}, nil
}

// DialUpstream opens a connection to the upstream proxy and tunnels a
// CONNECT to target through it, dispatching on upstream.Protocol. The
// returned net.Conn is ready for byte-stream bridging.
//
// target is passed verbatim — never resolved locally. This is what keeps
// the geo-routing promise across both webshare and manual upstreams.
func (m *Manager) DialUpstream(ctx context.Context, upstream *model.UpstreamProxy, upstreamPassword, target string) (net.Conn, error) {
	// The built-in "default" upstream has no proxy hop: dial the target straight
	// out of the daemon's own host network. Dispatched on Source (not Protocol)
	// because a default row carries only a filler protocol value.
	if upstream.Source == repo.SourceDefault {
		return m.dialDirect(ctx, target)
	}
	switch upstream.Protocol {
	case repo.ProtocolHTTPS:
		return m.dialViaHTTPSConnect(ctx, upstream, upstreamPassword, target)
	case repo.ProtocolSOCKS5:
		return m.dialViaSOCKS5(ctx, upstream, upstreamPassword, target)
	case repo.ProtocolHTTP, "":
		return m.dialViaHTTPConnect(ctx, upstream, upstreamPassword, target)
	default:
		return nil, fmt.Errorf("%w: unsupported upstream protocol %q", ErrUpstreamDial, upstream.Protocol)
	}
}

// DialHTTPUpstream is preserved for callers and tests that predate the
// per-protocol dispatch. It is a thin wrapper that always takes the
// http-CONNECT path, matching the historical behavior of every upstream
// before manual proxies existed.
func (m *Manager) DialHTTPUpstream(ctx context.Context, upstream *model.UpstreamProxy, upstreamPassword, target string) (net.Conn, error) {
	return m.dialViaHTTPConnect(ctx, upstream, upstreamPassword, target)
}

// Latency-probe target: Google's generate_204 endpoint over plain HTTP. A
// successful fetch returns 204 No Content, a tiny, fast response ideal for
// latency measurement.
const (
	latencyTarget  = "www.gstatic.com:80"
	latencyPath    = "/generate_204"
	latencyTimeout = 10 * time.Second
)

// MeasureLatency fetches http://www.gstatic.com/generate_204 THROUGH the given
// upstream proxy and returns the round-trip latency — proxy connect + CONNECT
// handshake + the request→204, i.e. the latency a real request would see via
// this proxy. A dial error, timeout, or non-2xx status returns an error.
func (m *Manager) MeasureLatency(ctx context.Context, upstream *model.UpstreamProxy, password string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, latencyTimeout)
	defer cancel()

	start := time.Now()
	conn, err := m.DialUpstream(ctx, upstream, password, latencyTarget)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	req := "GET " + latencyPath + " HTTP/1.1\r\n" +
		"Host: www.gstatic.com\r\n" +
		"User-Agent: pio-latency\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return 0, fmt.Errorf("latency write: %w", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, fmt.Errorf("latency read: %w", err)
	}
	latency := time.Since(start)
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("latency: unexpected status %d", resp.StatusCode)
	}
	return latency, nil
}

// dialDirect connects straight to target using the daemon's own network — no
// upstream proxy, no CONNECT/SOCKS handshake. This backs the built-in "default"
// upstream: traffic egresses from the host the daemon runs on. The returned
// conn is handed unchanged to Bridge, so both listener paths (HTTP CONNECT and
// SOCKS5) work uniformly. m.dialer.Timeout bounds the dial when ctx has none.
func (m *Manager) dialDirect(ctx context.Context, target string) (net.Conn, error) {
	conn, err := m.directDialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("%w: direct dial %s: %v", ErrUpstreamDial, target, err)
	}
	return conn, nil
}

// dialViaHTTPConnect opens a TCP connection to upstream.Host:upstream.Port,
// sends an HTTP CONNECT for target, and awaits the 200 response.
func (m *Manager) dialViaHTTPConnect(ctx context.Context, upstream *model.UpstreamProxy, upstreamPassword, target string) (net.Conn, error) {
	addr := net.JoinHostPort(upstream.Host, strconv.Itoa(upstream.Port))
	conn, err := m.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: dial %s: %v", ErrUpstreamDial, addr, err)
	}
	return m.finishHTTPConnect(ctx, conn, upstream, upstreamPassword, target)
}

// dialViaHTTPSConnect TLS-wraps the TCP dial (so the upstream sees a TLS
// proxy connection, e.g. Cloudflare-fronted proxies) then performs an
// identical HTTP CONNECT handshake.
func (m *Manager) dialViaHTTPSConnect(ctx context.Context, upstream *model.UpstreamProxy, upstreamPassword, target string) (net.Conn, error) {
	addr := net.JoinHostPort(upstream.Host, strconv.Itoa(upstream.Port))
	rawConn, err := m.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: dial %s: %v", ErrUpstreamDial, addr, err)
	}
	// SECURITY: do NOT set InsecureSkipVerify. ServerName drives both SNI
	// and cert-chain validation; an upstream that can't present a cert
	// matching upstream.Host should fail the dial closed.
	tlsConn := tls.Client(rawConn, &tls.Config{ServerName: upstream.Host})
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(m.dialTimeout))
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		// Close via tlsConn so the wrapper's state machine is torn down
		// cleanly; tlsConn.Close also closes the underlying rawConn.
		_ = tlsConn.Close()
		return nil, fmt.Errorf("%w: tls handshake %s: %v", ErrUpstreamDial, addr, err)
	}
	return m.finishHTTPConnect(ctx, tlsConn, upstream, upstreamPassword, target)
}

// finishHTTPConnect drives the CONNECT request/response over an already-
// established net.Conn (plain TCP or TLS) and returns the conn ready for
// duplex copying.
func (m *Manager) finishHTTPConnect(ctx context.Context, conn net.Conn, upstream *model.UpstreamProxy, upstreamPassword, target string) (net.Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(m.dialTimeout))
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: http.Header{},
	}
	// Only attach Proxy-Authorization if the upstream has a username.
	// A bare password (no user) is invalid Basic auth — the upstream
	// sees ":pwd" and treats it as a missing user. The API layer rejects
	// that shape; this matches the policy as defense in depth.
	if upstream.Username != "" {
		auth := upstream.Username + ":" + upstreamPassword
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: write CONNECT: %v", ErrUpstreamDial, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: read CONNECT response: %v", ErrUpstreamDial, err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusProxyAuthRequired {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: upstream returned 407", ErrUpstreamAuth)
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: upstream returned status %d", ErrUpstreamDial, resp.StatusCode)
	}
	// Clear the deadline now that the handshake is done; Bridge will set
	// SetDeadline(now) on cancel to force a teardown within ~1 TCP RTT.
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// dialViaSOCKS5 implements the RFC 1928 client side: METHOD negotiate
// (offer USERNAME/PASSWORD = 0x02 and NO-AUTH = 0x00), optional RFC 1929
// sub-negotiate, then CONNECT with ATYP=domain so the upstream resolves.
// target must be "host:port" (verbatim from the listener).
func (m *Manager) dialViaSOCKS5(ctx context.Context, upstream *model.UpstreamProxy, upstreamPassword, target string) (net.Conn, error) {
	addr, err := socks5DomainAddr(target)
	if err != nil {
		return nil, err
	}
	conn, err := m.socks5Open(ctx, upstream, upstreamPassword)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append([]byte{0x05, socks5CmdConnect, 0x00}, addr...)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: socks5 connect write: %v", ErrUpstreamDial, err)
	}
	// BND.ADDR is drained but unused: the bridge must start at a clean offset.
	if _, err := readSOCKS5Reply(conn, "connect"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// SOCKS5 request commands sent to an upstream.
const (
	socks5CmdConnect byte = 0x01
	socks5CmdBind    byte = 0x02
	socks5CmdUDP     byte = 0x03
)

// socks5Open dials a socks5 upstream and completes method negotiation plus the
// optional RFC 1929 sub-negotiation. The returned conn still carries the
// handshake deadline; the caller clears it once its request is answered.
func (m *Manager) socks5Open(ctx context.Context, upstream *model.UpstreamProxy, upstreamPassword string) (net.Conn, error) {
	addr := net.JoinHostPort(upstream.Host, strconv.Itoa(upstream.Port))
	conn, err := m.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: dial %s: %v", ErrUpstreamDial, addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(m.dialTimeout))
	}

	// Same rule as HTTP CONNECT: a SOCKS5 USERNAME/PASSWORD sub-negotiate
	// requires a non-empty username; an empty ULEN may be rejected by
	// real-world servers as malformed.
	hasAuth := upstream.Username != ""

	// Method negotiate: VER=5, NMETHODS=1, METHODS=[0x02 or 0x00].
	method := byte(0x00) // NO AUTH
	if hasAuth {
		method = byte(0x02) // USERNAME/PASSWORD
	}
	if _, err := conn.Write([]byte{0x05, 0x01, method}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: socks5 greet: %v", ErrUpstreamDial, err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: socks5 greet read: %v", ErrUpstreamDial, err)
	}
	if resp[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: socks5 bad version %#x", ErrUpstreamDial, resp[0])
	}
	if resp[1] == 0xFF {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: socks5 server rejected offered auth methods", ErrUpstreamAuth)
	}
	if resp[1] != method {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: socks5 method mismatch (got %#x want %#x)", ErrUpstreamDial, resp[1], method)
	}

	if hasAuth {
		// RFC 1929: VER=1, ULEN, UNAME, PLEN, PASSWD. Validate lengths
		// BEFORE we use them in the cap arithmetic so the reader sees
		// the bound check first.
		if len(upstream.Username) > 255 || len(upstreamPassword) > 255 {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: socks5 creds too long", ErrUpstreamDial)
		}
		buf := make([]byte, 0, 3+len(upstream.Username)+len(upstreamPassword))
		buf = append(buf, 0x01, byte(len(upstream.Username)))
		buf = append(buf, []byte(upstream.Username)...)
		buf = append(buf, byte(len(upstreamPassword)))
		buf = append(buf, []byte(upstreamPassword)...)
		if _, err := conn.Write(buf); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: socks5 auth write: %v", ErrUpstreamDial, err)
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: socks5 auth read: %v", ErrUpstreamDial, err)
		}
		if ar[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: socks5 server denied credentials", ErrUpstreamAuth)
		}
	}
	return conn, nil
}

// socks5DomainAddr encodes target ("host:port") as ATYP=domain + DST.ADDR +
// DST.PORT. Always the domain form, even for IP literals, so the upstream does
// any resolving.
func socks5DomainAddr(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("%w: socks5 target %q: %v", ErrUpstreamDial, target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("%w: socks5 bad port %q", ErrUpstreamDial, portStr)
	}
	// Validate host length BEFORE we use it for the cap arithmetic.
	if len(host) > 255 {
		return nil, fmt.Errorf("%w: socks5 host too long", ErrUpstreamDial)
	}
	out := make([]byte, 0, 4+len(host))
	out = append(out, 0x03, byte(len(host)))
	out = append(out, []byte(host)...)
	return binary.BigEndian.AppendUint16(out, uint16(port)), nil
}

// socks5Reply is one parsed upstream reply. Raw is the reply exactly as
// received, for relaying to a client verbatim (BIND).
type socks5Reply struct {
	Raw  []byte
	Host string // BND.ADDR: an IP literal or a domain name
	Port int
}

// readSOCKS5Reply reads [VER, REP, RSV, ATYP, BND.ADDR, BND.PORT] and fails
// unless REP is 0x00. op names the request in error messages.
func readSOCKS5Reply(conn net.Conn, op string) (*socks5Reply, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, fmt.Errorf("%w: socks5 reply head: %v", ErrUpstreamDial, err)
	}
	if head[0] != 0x05 {
		return nil, fmt.Errorf("%w: socks5 reply ver %#x", ErrUpstreamDial, head[0])
	}
	if head[1] != 0x00 {
		return nil, fmt.Errorf("%w: socks5 %s failed (rep=%#x)", ErrUpstreamDial, op, head[1])
	}
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return nil, fmt.Errorf("%w: socks5 reply domain len: %v", ErrUpstreamDial, err)
		}
		head = append(head, lb[0])
		addrLen = int(lb[0])
	default:
		return nil, fmt.Errorf("%w: socks5 reply atyp %#x", ErrUpstreamDial, head[3])
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return nil, fmt.Errorf("%w: socks5 reply addr: %v", ErrUpstreamDial, err)
	}
	r := &socks5Reply{
		Raw:  append(head, rest...),
		Port: int(binary.BigEndian.Uint16(rest[addrLen:])),
	}
	if head[3] == 0x03 {
		r.Host = string(rest[:addrLen])
	} else {
		r.Host = net.IP(rest[:addrLen]).String()
	}
	return r, nil
}

// Bridge copies bytes in both directions between clientConn and
// upstreamConn until either side closes or ctx is cancelled. The two
// canonical end-of-stream paths are:
//
//   - External cancellation (Phase 4 hot-switch): ctx.Done() fires, the
//     watcher sets a past deadline on BOTH sockets, both io.Copy goroutines
//     unblock within ~1 TCP RTT.
//   - One direction completes first (the usual "client closed its half"
//     case): the completing goroutine cancels a derived bridge context,
//     which trips the same deadline path on the OTHER socket so its
//     blocked Read returns immediately instead of hanging forever.
//
// Both sockets are Close()'d via defer regardless of how Bridge returns,
// so FDs do not leak. The caller is expected to register the connection
// in a registry (Phase 4) before calling and to deregister after return.
func Bridge(ctx context.Context, clientConn, upstreamConn net.Conn) (bytesIn, bytesOut int64, err error) {
	defer clientConn.Close()
	defer upstreamConn.Close()

	// bridgeCtx is cancelled either by the caller's ctx OR by whichever
	// io.Copy direction returns first. The watcher goroutine reacts to
	// bridgeCtx.Done() by setting a past deadline on both sockets, which
	// is the only reliable way to interrupt a blocked TCP Read.
	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-bridgeCtx.Done():
			deadline := time.Now()
			_ = clientConn.SetDeadline(deadline)
			_ = upstreamConn.SetDeadline(deadline)
		case <-done:
		}
	}()

	var (
		in  atomic.Int64
		out atomic.Int64
		wg  sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel() // first direction to finish wakes the other
		n, _ := io.Copy(upstreamConn, clientConn)
		in.Store(n)
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		n, _ := io.Copy(clientConn, upstreamConn)
		out.Store(n)
	}()
	wg.Wait()
	return in.Load(), out.Load(), ctx.Err()
}

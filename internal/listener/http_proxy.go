// Package listener implements the local HTTP and SOCKS5 forward proxies
// that clients connect to. Both translate client requests into HTTP
// CONNECT calls against the webshare upstream selected by routing.
//
// Phase 2 ships the HTTP listener; Phase 3 adds SOCKS5. Hot-switch
// (Phase 4) does not require listener-side changes — cancellation
// propagates via the CancelGroup context, through tunnel.Bridge for tunnels
// and handleAbsoluteForm's own teardown for plain-HTTP requests.
package listener

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/guofan/pio/internal/auth"
	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/tunnel"
)

// HTTPProxy is the local-side HTTP forward proxy.
//
// Lifecycle:
//   p := NewHTTPProxy(":0", mgr, reg, log)
//   if err := p.Bind(); err != nil { ... }   // socket exists now
//   addr := p.Addr()                          // safe to read after Bind
//   go p.Serve(ctx)                           // accept loop until ctx cancel
//
// reg may be nil; when non-nil, every accepted+authenticated connection
// is Registered before Bridge starts and Deregistered after it returns,
// so Phase 4's hot-switch can force-close them via the registry.
type HTTPProxy struct {
	bindAddr string
	mgr      *tunnel.Manager
	reg      *registry.ConnectionRegistry
	deny     *auth.DenyList
	log      *slog.Logger
	ln       net.Listener
	// bound, when set, is the local user every connection is served as: no
	// Proxy-Authorization is required (see UnifiedProxy.SetBoundUser).
	bound string
}

// NewHTTPProxy returns an unbound proxy. Call Bind then Serve. deny may be
// nil; when non-nil, 10 auth failures within 60s from one client IP lead
// to a 5-min 403 ban (per US-019).
func NewHTTPProxy(bindAddr string, mgr *tunnel.Manager, reg *registry.ConnectionRegistry, deny *auth.DenyList, log *slog.Logger) *HTTPProxy {
	if log == nil {
		log = slog.Default()
	}
	return &HTTPProxy{bindAddr: bindAddr, mgr: mgr, reg: reg, deny: deny, log: log}
}

// Bind opens the TCP listener but does not start accepting. Safe to call
// once; subsequent calls error out.
func (p *HTTPProxy) Bind() error {
	if p.ln != nil {
		return fmt.Errorf("http proxy already bound to %s", p.ln.Addr())
	}
	ln, err := net.Listen("tcp", p.bindAddr)
	if err != nil {
		return fmt.Errorf("http listener bind %s: %w", p.bindAddr, err)
	}
	p.ln = ln
	return nil
}

// Addr returns the bound address. Returns the configured bindAddr until
// Bind succeeds.
func (p *HTTPProxy) Addr() string {
	if p.ln == nil {
		return p.bindAddr
	}
	return p.ln.Addr().String()
}

// Serve runs the accept loop until ctx is cancelled or the listener is
// closed. Returns nil for normal shutdown.
func (p *HTTPProxy) Serve(ctx context.Context) error {
	if p.ln == nil {
		return fmt.Errorf("http proxy: Serve called before Bind")
	}
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			_ = p.ln.Close()
		case <-stopped:
		}
	}()

	var wg sync.WaitGroup
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			wg.Wait()
			return fmt.Errorf("accept: %w", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.handleConn(ctx, conn)
		}()
	}
}

// Close stops accepting new connections; in-flight handlers continue.
func (p *HTTPProxy) Close() error {
	if p.ln != nil {
		return p.ln.Close()
	}
	return nil
}

// handleConn reads the first request, authenticates, then dispatches.
func (p *HTTPProxy) handleConn(ctx context.Context, conn net.Conn) {
	// Deny-list gate runs BEFORE reading the request body — banned IPs
	// don't get to consume any parser time.
	if p.deny != nil && p.deny.IsDenied(conn.RemoteAddr().String()) {
		writeStatus(conn, 403, "rate limited")
		return
	}

	// Bound the unauthenticated request head in time and size: ReadRequest
	// alone would wait forever on a stalled client and buffer an endless
	// header line until piod runs out of memory.
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	head := &io.LimitedReader{R: conn, N: http.DefaultMaxHeaderBytes}
	br := bufio.NewReader(head)
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = conn.Close()
		return
	}
	head.N = math.MaxInt64 // a plain-HTTP request body streams uncapped
	_ = conn.SetReadDeadline(time.Time{})

	username := p.bound
	var route *tunnel.Route
	if p.bound != "" {
		route, err = p.mgr.AcquireBound(p.bound)
		if err != nil {
			p.log.Warn("bound user not routable", "user", p.bound, "err", err)
			write502(conn, "upstream not available")
			return
		}
	} else {
		var password string
		var ok bool
		username, password, ok = parseProxyAuth(req.Header.Get("Proxy-Authorization"))
		if !ok {
			write407(conn, "missing or malformed Proxy-Authorization")
			return
		}
		route, err = p.mgr.AcquireRoute(ctx, username, password)
		if err != nil {
			// Record auth failures so the deny-list can ban abusive clients.
			// Log the client IP when a ban first trips: bans were silent, which
			// is exactly why a single mis-configured client (whose IP collapses
			// with everyone else's under a SNAT'ing Service) could take down all
			// proxy access with no trace. With externalTrafficPolicy: Local the
			// logged IP is the real client, so the offender is identifiable.
			if p.deny != nil && (errors.Is(err, tunnel.ErrUnknownUser) || errors.Is(err, tunnel.ErrBadPassword)) {
				if p.deny.RecordFailure(conn.RemoteAddr().String()) {
					p.log.Warn("client banned: too many proxy auth failures",
						"client", clientIP(conn.RemoteAddr().String()))
				}
			}
			p.handleAuthError(conn, err)
			return
		}
	}

	// The upstream depends on the target: the user's domain rules are
	// matched against the request's authority.
	authority, ok := requestAuthority(req)
	if !ok {
		write400(conn, "absolute-form URL required")
		return
	}
	hop, err := route.For(authority)
	if err != nil {
		p.handleAuthError(conn, err)
		return
	}

	// Derive a per-connection context from the hop's parent (the mapping's
	// CancelGroup for the default route) so a hot-switch tears this conn
	// down via Bridge's deadline trip.
	connCtx, cancelConn := context.WithCancel(hop.Parent)
	defer cancelConn()

	// Register with the connection registry so the registry can wake this
	// goroutine via cancelConn during a mapping swap, a rule change or a
	// force-disconnect. Target is the routed authority (host:port), the form
	// rule re-evaluation after a rule change matches against.
	if p.reg != nil {
		ac := &registry.ActiveConnection{
			Username:   username,
			UpstreamID: hop.Upstream.ID,
			ClientAddr: conn.RemoteAddr().String(),
			Protocol:   "http",
			Target:     authority,
			Rule:       hop.Rule,
			AcceptedAt: time.Now(),
			CancelFunc: cancelConn,
		}
		connID := p.reg.Register(ac)
		defer p.reg.Deregister(connID)
	}
	// A rule or mapping change between route selection and Register would
	// have swept the registry without seeing this connection.
	if p.mgr.Stale(route, hop, authority) {
		write502(conn, "route changed, retry")
		return
	}

	if req.Method == http.MethodConnect {
		p.handleConnect(connCtx, conn, authority, hop.Upstream, hop.UpstreamPwd)
		return
	}
	p.handleAbsoluteForm(connCtx, conn, req, authority, hop.Upstream, hop.UpstreamPwd)
}

// requestAuthority returns the host:port a request is for: the CONNECT
// target, or an absolute-form URL's host with the scheme's default port. ok
// is false for a non-CONNECT request without an absolute-form URL.
func requestAuthority(req *http.Request) (string, bool) {
	if req.Method == http.MethodConnect {
		if req.RequestURI != "" {
			return req.RequestURI, true // for CONNECT, RequestURI is host:port
		}
		return req.Host, req.Host != ""
	}
	if req.URL == nil || req.URL.Host == "" {
		return "", false
	}
	authority := req.URL.Host
	if req.URL.Port() == "" {
		if req.URL.Scheme == "https" {
			authority = net.JoinHostPort(req.URL.Hostname(), "443")
		} else {
			authority = net.JoinHostPort(req.URL.Hostname(), "80")
		}
	}
	return authority, true
}

// handleConnect implements CONNECT host:port over the dialed upstream.
func (p *HTTPProxy) handleConnect(ctx context.Context, clientConn net.Conn, target string, upstream *model.UpstreamProxy, upstreamPwd string) {
	upConn, err := p.mgr.DialUpstream(ctx, upstream, upstreamPwd, target)
	if err != nil {
		write502(clientConn, "upstream dial failed")
		p.log.Warn("connect dial failed", "target", target, "err", err)
		return
	}
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}
	_, _, _ = tunnel.Bridge(ctx, clientConn, upConn)
}

// handleAbsoluteForm proxies one non-CONNECT (plain HTTP) request: it dials
// the destination's authority through the upstream, sends the request in
// origin-form with hop-by-hop headers (Proxy-Authorization included)
// stripped, relays the response with Connection: close, then closes both
// sides.
//
// One request per client connection is deliberate. A keep-alive client sends
// its next requests on the same connection, each with Proxy-Authorization and
// possibly for another host; raw-bridging the rest of the connection would
// hand them unparsed to this request's origin, credentials included. Closing
// makes the client reconnect, and handleConn parses and authenticates the
// next request like the first.
func (p *HTTPProxy) handleAbsoluteForm(ctx context.Context, clientConn net.Conn, req *http.Request, authority string, upstream *model.UpstreamProxy, upstreamPwd string) {
	defer clientConn.Close()
	upConn, err := p.mgr.DialUpstream(ctx, upstream, upstreamPwd, authority)
	if err != nil {
		write502(clientConn, "upstream dial failed")
		return
	}
	defer upConn.Close()
	// A hot-switch cancels ctx; closing both sockets unblocks whichever read
	// or write the exchange is parked in.
	stop := context.AfterFunc(ctx, func() {
		_ = clientConn.Close()
		_ = upConn.Close()
	})
	defer stop()

	StripHopByHop(req.Header)
	req.Trailer = nil // a chunked body's trailers could carry Proxy-Authorization too
	req.Close = true
	// Request.Write emits origin-form (path+query) with Host from the URL and
	// re-frames the body; an empty User-Agent keeps it from adding Go's own.
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header["User-Agent"] = []string{""}
	}
	if err := req.Write(upConn); err != nil {
		write502(clientConn, "upstream write failed")
		return
	}

	// Nothing more is read from the client, so watch it: a client that goes
	// away while the origin is slow to answer must free the upstream now, not
	// whenever the origin replies.
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		var b [512]byte
		for {
			if _, err := clientConn.Read(b[:]); err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					_ = upConn.Close()
				}
				return
			}
		}
	}()
	defer func() {
		_ = clientConn.SetReadDeadline(time.Unix(1, 0))
		<-watchDone
	}()

	// Cap the response heads (1xx included) as a server caps request heads;
	// ReadResponse alone would buffer a hostile origin's endless header line
	// until piod runs out of memory.
	head := &io.LimitedReader{R: upConn, N: http.DefaultMaxHeaderBytes}
	upBR := bufio.NewReader(head)
	resp, err := http.ReadResponse(upBR, req)
	// Skip interim 1xx responses: the request body has already been sent in
	// full, so e.g. 100 Continue carries nothing the client still needs.
	for err == nil && resp.StatusCode < 200 {
		resp, err = http.ReadResponse(upBR, req)
	}
	if err != nil {
		write502(clientConn, "upstream response invalid")
		return
	}
	head.N = math.MaxInt64 // the body streams uncapped
	StripHopByHop(resp.Header)
	resp.Close = true
	bw := bufio.NewWriter(clientConn)
	resp.Body = flushingBody{ReadCloser: resp.Body, w: bw}
	// struct{ io.Writer } hides bw.ReadFrom, which would pass bw's own buffer
	// to flushingBody.Read — and that Read flushes the same buffer.
	if err := resp.Write(struct{ io.Writer }{bw}); err == nil {
		_ = bw.Flush()
	}
}

// flushingBody flushes w before each read of the upstream response body, so
// the response head and every body chunk reach the client without waiting
// for w's buffer to fill (streamed responses stay streamed).
type flushingBody struct {
	io.ReadCloser
	w *bufio.Writer
}

func (b flushingBody) Read(p []byte) (int, error) {
	if err := b.w.Flush(); err != nil {
		return 0, err
	}
	return b.ReadCloser.Read(p)
}

// handleAuthError maps tunnel sentinel errors to HTTP responses.
func (p *HTTPProxy) handleAuthError(conn net.Conn, err error) {
	switch {
	case errors.Is(err, tunnel.ErrUnknownUser), errors.Is(err, tunnel.ErrBadPassword):
		write407(conn, "invalid credentials")
	case errors.Is(err, tunnel.ErrBrokenMapping):
		write502(conn, "upstream not available")
	default:
		write502(conn, "internal error")
	}
}

// clientIP strips the ephemeral port from a "host:port" RemoteAddr so logs
// show the host the deny-list actually keys on (bans are per-IP, port-agnostic).
func clientIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// parseProxyAuth extracts (username, password) from a Basic header.
func parseProxyAuth(h string) (string, string, bool) {
	if !strings.HasPrefix(h, "Basic ") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
	if err != nil {
		return "", "", false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func write407(conn net.Conn, msg string) {
	body := []byte(msg + "\n")
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 407 Proxy Authentication Required\r\n"+
			"Proxy-Authenticate: Basic realm=\"pio\"\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n", len(body))
	_, _ = conn.Write(body)
	_ = conn.Close()
}

func write502(conn net.Conn, msg string) {
	body := []byte(msg + "\n")
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 502 Bad Gateway\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n", len(body))
	_, _ = conn.Write(body)
	_ = conn.Close()
}

func write400(conn net.Conn, msg string) {
	writeStatus(conn, 400, msg)
}

// writeStatus writes a generic short response with the given status code.
func writeStatus(conn net.Conn, code int, msg string) {
	body := []byte(msg + "\n")
	statusText := http.StatusText(code)
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 %d %s\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n", code, statusText, len(body))
	_, _ = conn.Write(body)
	_ = conn.Close()
}

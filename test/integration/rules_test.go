package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/guofan/pio/internal/api"
	"github.com/guofan/pio/internal/auth"
	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/listener"
	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	"github.com/guofan/pio/internal/tunnel"
	"github.com/guofan/pio/internal/ws"
)

// echoProxy is a fake HTTP CONNECT upstream: it records each CONNECT target,
// answers 200, then echoes the tunnel's bytes itself. Targets never resolve,
// so tests can route arbitrary hostnames and still hold live tunnels.
type echoProxy struct {
	ln      net.Listener
	mu      sync.Mutex
	targets []string
	wg      sync.WaitGroup
}

func newEchoProxy(t *testing.T) *echoProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &echoProxy{ln: ln}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				p.mu.Lock()
				p.targets = append(p.targets, req.RequestURI)
				p.mu.Unlock()
				if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
					return
				}
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); p.wg.Wait() })
	return p
}

func (p *echoProxy) port() int { return p.ln.Addr().(*net.TCPAddr).Port }

func (p *echoProxy) saw() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

const (
	rulesUser, rulesPwd = "ruser", "rpw"
	upAID, upBID        = "aaaaaaaaaaaaaa01", "bbbbbbbbbbbbbb02"
)

// rulesScenario: user ruser maps to upstream A by default; upstream B is
// reachable by rule. main is the authenticating listener (with a deny list),
// bound is a bound listener serving every client as ruser.
type rulesScenario struct {
	db        *store.DBHandle
	core      *routing.Core
	mgr       *tunnel.Manager
	reg       *registry.ConnectionRegistry
	deny      *auth.DenyList
	a, b      *echoProxy
	mainAddr  string
	boundAddr string
	apiURL    string
}

func newRulesScenario(t *testing.T, rules ...model.UserRule) *rulesScenario {
	t.Helper()
	ctx := context.Background()
	a, b := newEchoProxy(t), newEchoProxy(t)
	db := store.MustOpenInMemoryTest(t)
	mk := make([]byte, crypto.MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 31)
	}
	if err := repo.EnsureDefaultUpstream(ctx, db.DB); err != nil {
		t.Fatal(err)
	}
	keyID, err := repo.InsertApiKey(ctx, db.DB, mk, "R", "sk_test")
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := crypto.Encrypt(mk, []byte("x"), crypto.ColumnAAD("upstream_proxies.encrypted_password"))
	for _, row := range []struct {
		id   string
		port int
	}{{upAID, a.port()}, {upBID, b.port()}} {
		if _, err := db.DB.ExecContext(ctx, `
			INSERT INTO upstream_proxies (id, source_api_key_id, host, port, username, encrypted_password, protocol,
				display_name, country_code, last_seen_at)
			VALUES (?, ?, '127.0.0.1', ?, 'u', ?, 'http', ?, 'US', datetime('now'))`,
			row.id, keyID, row.port, enc, "R-"+row.id); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.InsertLocalUser(ctx, db.DB, rulesUser, rulesPwd, ""); err != nil {
		t.Fatal(err)
	}
	idA := upAID
	if err := repo.UpdateLocalUserMapping(ctx, db.DB, rulesUser, &idA); err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplaceUserRules(ctx, db.DB, rulesUser, rules); err != nil {
		t.Fatal(err)
	}
	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	mgr := tunnel.New(core) // loopback guard stays ON: the default upstream must refuse 127.0.0.1
	reg := registry.New()
	deny := auth.New(nil)

	serve := func(p *listener.UnifiedProxy) string {
		if err := p.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = p.Serve(ctx) }()
		t.Cleanup(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Errorf("Serve did not return within 3s of cancel")
			}
		})
		return p.Addr()
	}
	mainAddr := serve(listener.NewUnifiedProxy("127.0.0.1:0", mgr, reg, deny, nil))
	bp := listener.NewUnifiedProxy("127.0.0.1:0", mgr, reg, nil, nil)
	bp.SetBoundUser(rulesUser)
	boundAddr := serve(bp)

	hub := ws.NewHub(slog.Default())
	t.Cleanup(hub.Close)
	srv := httptest.NewServer(api.New(api.Deps{DB: db.DB, MasterKey: mk, Core: core, Registry: reg, Hub: hub}).Handler())
	t.Cleanup(srv.Close)

	return &rulesScenario{db: db, core: core, mgr: mgr, reg: reg, deny: deny, a: a, b: b,
		mainAddr: mainAddr, boundAddr: boundAddr, apiURL: srv.URL}
}

func rule(domain, upstreamID string) model.UserRule {
	return model.UserRule{Username: rulesUser, Domain: domain, UpstreamProxyID: &upstreamID}
}

// httpConnect sends CONNECT target (with credentials unless user is "") and
// returns the status and, on 200, the open tunnel.
func httpConnect(t *testing.T, proxyAddr, target, user, pass string) (int, net.Conn) {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if user != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return resp.StatusCode, nil
	}
	t.Cleanup(func() { _ = conn.Close() })
	return resp.StatusCode, conn
}

// socksConnect runs a SOCKS5 CONNECT to a domain target. methods are the
// client's offered auth methods; user/pass are sent when 0x02 is chosen.
// Returns the reply code (0 = success) and the open conn on success.
func socksConnect(t *testing.T, proxyAddr, host string, port uint16, methods []byte, user, pass string) (byte, net.Conn) {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		t.Fatal(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(conn, sel); err != nil {
		t.Fatalf("method selection: %v", err)
	}
	switch sel[1] {
	case 0x00:
	case 0x02:
		pkt := append([]byte{0x01, byte(len(user))}, user...)
		pkt = append(append(pkt, byte(len(pass))), pass...)
		if _, err := conn.Write(pkt); err != nil {
			t.Fatal(err)
		}
		st := make([]byte, 2)
		if _, err := io.ReadFull(conn, st); err != nil || st[1] != 0x00 {
			_ = conn.Close()
			return 0xff, nil
		}
	default:
		_ = conn.Close()
		return 0xff, nil
	}
	pkt := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
	pkt = binary.BigEndian.AppendUint16(pkt, port)
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("socks reply: %v", err)
	}
	_ = conn.SetDeadline(time.Time{})
	if reply[1] != 0x00 {
		_ = conn.Close()
		return reply[1], nil
	}
	t.Cleanup(func() { _ = conn.Close() })
	return 0, conn
}

func assertEcho(t *testing.T, conn net.Conn, what string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatalf("%s: write: %v", what, err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("%s: echo = %q, %v; want live tunnel", what, buf, err)
	}
}

func assertClosed(t *testing.T, conn net.Conn, what string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "x")
	buf := make([]byte, 1)
	for {
		if _, err := conn.Read(buf); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("%s: still open after 2s; want torn down", what)
			}
			return
		}
	}
}

// AC3: a matching rule beats the default route, for HTTP CONNECT, plain-HTTP
// absolute-form requests and SOCKS5 CONNECT; non-matching targets keep the
// default route.
func TestRules_RouteByTarget(t *testing.T) {
	s := newRulesScenario(t, rule("example.test", upBID))

	if code, conn := httpConnect(t, s.mainAddr, "x.example.test:443", rulesUser, rulesPwd); code != 200 {
		t.Fatalf("CONNECT x.example.test = %d", code)
	} else {
		assertEcho(t, conn, "rule tunnel")
	}
	if code, _ := httpConnect(t, s.mainAddr, "notexample.test:443", rulesUser, rulesPwd); code != 200 {
		t.Fatalf("CONNECT notexample.test = %d", code)
	}
	if rep, _ := socksConnect(t, s.mainAddr, "y.example.test", 443, []byte{0x02}, rulesUser, rulesPwd); rep != 0 {
		t.Fatalf("SOCKS5 CONNECT y.example.test rep = %d", rep)
	}

	// Plain HTTP: the absolute-form authority is what the rule matches.
	conn, err := net.Dial("tcp", s.mainAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := base64.StdEncoding.EncodeToString([]byte(rulesUser + ":" + rulesPwd))
	fmt.Fprintf(conn, "GET http://z.example.test/p HTTP/1.1\r\nHost: z.example.test\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.ReadAll(conn) // the echo upstream echoes the request back; only routing is checked

	b, a := s.b.saw(), s.a.saw()
	for _, want := range []string{"x.example.test:443", "y.example.test:443", "z.example.test:80"} {
		if !contains(b, want) {
			t.Errorf("upstream B did not see %s; B saw %v", want, b)
		}
	}
	if !contains(a, "notexample.test:443") || len(a) != 1 {
		t.Errorf("upstream A saw %v; want only notexample.test:443", a)
	}
}

// AC5: remapping the default upstream tears down default-routed tunnels only;
// a rule-routed tunnel survives because its route did not change.
func TestRules_RemapDefaultKeepsRuleTunnel(t *testing.T) {
	s := newRulesScenario(t, rule("example.test", upBID))
	_, ruleConn := httpConnect(t, s.mainAddr, "x.example.test:443", rulesUser, rulesPwd)
	_, defConn := httpConnect(t, s.mainAddr, "other.test:443", rulesUser, rulesPwd)
	assertEcho(t, ruleConn, "rule tunnel before remap")
	assertEcho(t, defConn, "default tunnel before remap")

	err := s.core.SwapUserMapping(context.Background(), rulesUser, upBID, func(old *routing.ResolvedUser) {
		s.reg.CloseByUserUpstream(old.Username, old.UpstreamID)
	})
	if err != nil {
		t.Fatal(err)
	}
	assertClosed(t, defConn, "default tunnel after remap")
	assertEcho(t, ruleConn, "rule tunnel after remap")
}

// AC6: a rule whose upstream disappears (FK sets it NULL) refuses matching
// targets instead of falling back to the default; other targets still work.
func TestRules_BrokenRuleRefused(t *testing.T) {
	s := newRulesScenario(t, rule("example.test", upBID))
	ctx := context.Background()
	if _, err := s.db.DB.ExecContext(ctx, `DELETE FROM upstream_proxies WHERE id = ?`, upBID); err != nil {
		t.Fatal(err)
	}
	if err := s.core.RebuildAfterSync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if code, _ := httpConnect(t, s.mainAddr, "x.example.test:443", rulesUser, rulesPwd); code != http.StatusBadGateway {
		t.Errorf("CONNECT via broken rule = %d; want 502", code)
	}
	if rep, _ := socksConnect(t, s.mainAddr, "x.example.test", 443, []byte{0x02}, rulesUser, rulesPwd); rep == 0 {
		t.Error("SOCKS5 CONNECT via broken rule succeeded")
	}
	if code, _ := httpConnect(t, s.mainAddr, "other.test:443", rulesUser, rulesPwd); code != 200 {
		t.Errorf("CONNECT non-matching = %d; want 200", code)
	}
	if contains(s.a.saw(), "x.example.test:443") {
		t.Error("broken rule fell back to the default upstream")
	}
}

func putRules(t *testing.T, apiURL string, rules ...map[string]string) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"rules": rules})
	req, _ := http.NewRequest(http.MethodPut, apiURL+"/api/v1/users/"+rulesUser+"/rules", bytes.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 {
		t.Fatalf("PUT rules = %d %v", resp.StatusCode, out)
	}
	return out
}

// AC4: changing rules through the API closes exactly the live connections
// whose route changed; unaffected ones keep running.
func TestRules_PutClosesOnlyRerouted(t *testing.T) {
	s := newRulesScenario(t, rule("a.test", upBID))
	_, ruleConn := httpConnect(t, s.mainAddr, "x.a.test:443", rulesUser, rulesPwd) // B via rule, stays
	_, keepConn := httpConnect(t, s.mainAddr, "b.test:443", rulesUser, rulesPwd)   // A by default, stays
	_, movedConn := httpConnect(t, s.mainAddr, "c.test:443", rulesUser, rulesPwd)  // A by default → B by new rule
	_, boundConn := httpConnect(t, s.boundAddr, "x.a.test:443", "", "")            // bound listener, same user, stays

	out := putRules(t, s.apiURL,
		map[string]string{"domain": "a.test", "upstream_proxy_id": upBID},
		map[string]string{"domain": "c.test", "upstream_proxy_id": upBID})
	if n, _ := out["closed_connections"].(float64); n != 1 {
		t.Errorf("closed_connections = %v; want 1", out["closed_connections"])
	}
	assertClosed(t, movedConn, "rerouted tunnel")
	assertEcho(t, ruleConn, "unchanged rule tunnel")
	assertEcho(t, keepConn, "unchanged default tunnel")
	assertEcho(t, boundConn, "unchanged bound tunnel")

	// The next connection to c.test takes the new route.
	if _, conn := httpConnect(t, s.mainAddr, "c.test:443", rulesUser, rulesPwd); conn == nil {
		t.Fatal("reconnect to c.test failed")
	}
	if !contains(s.b.saw(), "c.test:443") {
		t.Errorf("c.test not routed to B after PUT; B saw %v", s.b.saw())
	}
}

// AC7: a bound listener serves clients as its user without credentials —
// HTTP without Proxy-Authorization, SOCKS5 no-auth or ignored user/pass —
// applies that user's rules, and refuses UDP ASSOCIATE.
func TestBound_ServesAsBoundUser(t *testing.T) {
	s := newRulesScenario(t, rule("example.test", upBID))

	if code, conn := httpConnect(t, s.boundAddr, "x.example.test:443", "", ""); code != 200 {
		t.Fatalf("bound CONNECT = %d", code)
	} else {
		assertEcho(t, conn, "bound HTTP tunnel")
	}
	if rep, conn := socksConnect(t, s.boundAddr, "y.example.test", 443, []byte{0x00}, "", ""); rep != 0 {
		t.Fatalf("bound SOCKS5 no-auth rep = %d", rep)
	} else {
		assertEcho(t, conn, "bound SOCKS5 tunnel")
	}
	if rep, _ := socksConnect(t, s.boundAddr, "other.test", 443, []byte{0x02}, "junk", "junk"); rep != 0 {
		t.Fatalf("bound SOCKS5 user/pass rep = %d", rep)
	}
	if b := s.b.saw(); !contains(b, "x.example.test:443") || !contains(b, "y.example.test:443") {
		t.Errorf("bound connections did not follow the rule; B saw %v", b)
	}
	if !contains(s.a.saw(), "other.test:443") {
		t.Errorf("bound default route not used; A saw %v", s.a.saw())
	}

	// UDP ASSOCIATE is refused with 0x07 on bound listeners.
	conn, err := net.Dial("tcp", s.boundAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte{0x05, 1, 0x00})
	sel := make([]byte, 2)
	if _, err := io.ReadFull(conn, sel); err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0x07 {
		t.Fatalf("bound UDP ASSOCIATE reply = %v, %v; want rep 0x07", reply, err)
	}
}

// A ban earned on the main port (same client IP) must not cut off the bound
// listener: a mis-set password elsewhere in the same pod would otherwise take
// the whole browser offline.
func TestBound_IgnoresMainPortBan(t *testing.T) {
	s := newRulesScenario(t)
	for i := 0; i < 20; i++ {
		s.deny.RecordFailure("127.0.0.1:1")
	}
	if !s.deny.IsDenied("127.0.0.1:2") {
		t.Fatal("precondition: client IP should be banned on the main port")
	}
	// The main port drops a banned client without a reply.
	mc, err := net.Dial("tcp", s.mainAddr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(mc, "CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n")
	_ = mc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if resp, err := http.ReadResponse(bufio.NewReader(mc), nil); err == nil && resp.StatusCode == 200 {
		t.Fatal("precondition: banned client got through the main port")
	}
	mc.Close()
	if code, _ := httpConnect(t, s.boundAddr, "other.test:443", "", ""); code != 200 {
		t.Fatalf("bound CONNECT while banned on main = %d; want 200", code)
	}
}

// The default upstream behind a bound listener must not reach the daemon's
// own loopback (where the unauthenticated admin API listens).
func TestBound_DefaultRefusesLoopback(t *testing.T) {
	s := newRulesScenario(t, rule("loop.test", repo.DefaultUpstreamID))
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	port := strconv.Itoa(live.Addr().(*net.TCPAddr).Port)
	idDefault := repo.DefaultUpstreamID
	if err := s.core.SwapUserMapping(context.Background(), rulesUser, idDefault, nil); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"127.0.0.1:" + port, "localhost:" + port} {
		if code, _ := httpConnect(t, s.boundAddr, target, "", ""); code == 200 {
			t.Errorf("bound CONNECT %s via default = 200; want refusal", target)
		}
	}
}

// A connection whose route was chosen before a rule change, but registered
// after the change swept the registry, must be recognised as stale.
func TestRules_StaleAfterChange(t *testing.T) {
	s := newRulesScenario(t)
	ctx := context.Background()
	route, err := s.mgr.AcquireRoute(ctx, rulesUser, rulesPwd)
	if err != nil {
		t.Fatal(err)
	}
	hop, err := route.For("x.example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if s.mgr.Stale(route, hop, "x.example.test:443") {
		t.Fatal("fresh route reported stale")
	}
	if _, _, err := s.core.SwapUserRules(ctx, rulesUser, []model.UserRule{rule("example.test", upBID)}); err != nil {
		t.Fatal(err)
	}
	if !s.mgr.Stale(route, hop, "x.example.test:443") {
		t.Error("route chosen before the rule change not reported stale")
	}
	if s.mgr.Stale(route, hop, "other.test:443") {
		t.Error("unaffected target reported stale")
	}
}

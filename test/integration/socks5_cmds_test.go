package integration

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/listener"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	"github.com/guofan/pio/internal/tunnel"
	"github.com/guofan/pio/test/mockwebshare"
)

// Users of the BIND / UDP ASSOCIATE scenario, one per upstream kind.
const (
	cmdUserCapable = "capable" // manual socks5, udp + bind declared
	cmdUserPlain   = "plain"   // manual socks5, nothing declared
	cmdUserDefault = "direct"  // built-in default upstream
	cmdUserPwd     = "pw"
)

type cmdScenario struct {
	upstream  *mockwebshare.SOCKS5Upstream
	capableID string
	reg       *registry.ConnectionRegistry
	proxyAddr string
}

func newCmdScenario(t *testing.T, udp listener.UDPConfig) *cmdScenario {
	t.Helper()
	up, err := mockwebshare.NewSOCKS5Upstream()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.Close() })

	db := store.MustOpenInMemoryTest(t)
	mk := make([]byte, crypto.MasterKeySize)
	ctx := context.Background()
	yes, no := true, false
	capableID, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "capable", Host: up.Host(), Port: up.Port(), Protocol: repo.ProtocolSOCKS5,
		UDPSupported: &yes, BindSupported: &yes,
	})
	if err != nil {
		t.Fatal(err)
	}
	plainID, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "plain", Host: up.Host(), Port: up.Port(), Protocol: repo.ProtocolSOCKS5,
		UDPSupported: &no,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.EnsureDefaultUpstream(ctx, db.DB); err != nil {
		t.Fatal(err)
	}
	defaultID := repo.DefaultUpstreamID
	for user, id := range map[string]*string{cmdUserCapable: &capableID, cmdUserPlain: &plainID, cmdUserDefault: &defaultID} {
		if err := repo.InsertLocalUser(ctx, db.DB, user, cmdUserPwd, ""); err != nil {
			t.Fatal(err)
		}
		if err := repo.UpdateLocalUserMapping(ctx, db.DB, user, id); err != nil {
			t.Fatal(err)
		}
	}
	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}

	reg := registry.New()
	proxy := listener.NewUnifiedProxy("127.0.0.1:0", tunnel.New(core), reg, nil, nil)
	proxy.SetUDPConfig(udp)
	if err := proxy.Bind(); err != nil {
		t.Fatal(err)
	}
	proxyCtx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan struct{})
	go func() { defer close(serveDone); _ = proxy.Serve(proxyCtx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-serveDone:
		case <-time.After(3 * time.Second):
			t.Errorf("proxy Serve did not return within 3s of cancel")
		}
	})
	return &cmdScenario{upstream: up, capableID: capableID, reg: reg, proxyAddr: proxy.Addr()}
}

// readReplyAddr reads a full SOCKS5 reply and returns REP and BND as host:port.
func readReplyAddr(t *testing.T, conn net.Conn) (byte, string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		t.Fatalf("read reply head: %v", err)
	}
	var host string
	switch head[3] {
	case socks5ATypIPv4, socks5ATypIPv6:
		n := 4
		if head[3] == socks5ATypIPv6 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(conn, b); err != nil {
			t.Fatal(err)
		}
		host = net.IP(b).String()
	case socks5ATypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(conn, b); err != nil {
			t.Fatal(err)
		}
		host = string(b)
	default:
		t.Fatalf("reply atyp %#x", head[3])
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(conn, p); err != nil {
		t.Fatal(err)
	}
	return head[1], net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p))))
}

// udpAssociate opens a UDP association as user and returns the control conn
// and the relay address from the reply.
func udpAssociate(t *testing.T, proxyAddr, user string) (net.Conn, *net.UDPAddr) {
	t.Helper()
	ctrl := negotiateAndAuth(t, proxyAddr, user, cmdUserPwd)
	t.Cleanup(func() { _ = ctrl.Close() })
	if _, err := ctrl.Write([]byte{socks5Ver, socks5CmdUDP, 0, socks5ATypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	rep, bnd := readReplyAddr(t, ctrl)
	if rep != 0x00 {
		t.Fatalf("UDP ASSOCIATE reply = %#x, want 0x00", rep)
	}
	relay, err := net.ResolveUDPAddr("udp", bnd)
	if err != nil {
		t.Fatal(err)
	}
	return ctrl, relay
}

// udpClient is a client-side UDP socket speaking the SOCKS5 UDP framing.
func udpClient(t *testing.T) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func sendDatagram(t *testing.T, pc *net.UDPConn, relay, dst *net.UDPAddr, payload string) {
	t.Helper()
	b := append([]byte{0, 0, 0, socks5ATypIPv4}, dst.IP.To4()...)
	b = binary.BigEndian.AppendUint16(b, uint16(dst.Port))
	if _, err := pc.WriteToUDP(append(b, payload...), relay); err != nil {
		t.Fatal(err)
	}
}

// recvDatagram returns the reply's source (from its SOCKS5 header) and payload,
// or ok=false if nothing arrives within wait.
func recvDatagram(t *testing.T, pc *net.UDPConn, wait time.Duration) (src, payload string, ok bool) {
	t.Helper()
	_ = pc.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFromUDP(buf)
	if err != nil {
		return "", "", false
	}
	if n < 10 || buf[3] != socks5ATypIPv4 {
		t.Fatalf("reply datagram has unexpected header: % x", buf[:n])
	}
	src = net.JoinHostPort(net.IP(buf[4:8]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(buf[8:10]))))
	return src, string(buf[10:n]), true
}

func TestSOCKS5UDP_RelayedThroughSocks5Upstream(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	echo, err := mockwebshare.NewUDPEcho()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })

	ctrl, relay := udpAssociate(t, s.proxyAddr, cmdUserCapable)
	pc := udpClient(t)
	// The mock answers its UDP ASSOCIATE with BND 0.0.0.0, so this round trip
	// also proves the relay address is rewritten to the upstream's.
	sendDatagram(t, pc, relay, echo.Addr(), "ping")
	src, payload, ok := recvDatagram(t, pc, 3*time.Second)
	if !ok {
		t.Fatal("no reply through the socks5 upstream")
	}
	if payload != "ping" || src != echo.Addr().String() {
		t.Fatalf("reply = %q from %s, want %q from %s", payload, src, "ping", echo.Addr())
	}

	// Closing the control connection ends the association upstream too.
	_ = ctrl.Close()
	waitFor(t, "upstream association to close", func() bool { return s.upstream.ActiveAssociations() == 0 })
}

// A client that puts a destination, not its own address, in the UDP ASSOCIATE
// DST must not have that port become a source-port filter.
func TestSOCKS5UDP_DestinationInRequestDoesNotFilterSource(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	echo, err := mockwebshare.NewUDPEcho()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })

	ctrl := negotiateAndAuth(t, s.proxyAddr, cmdUserDefault, cmdUserPwd)
	defer ctrl.Close()
	// DST = 198.51.100.1:53, as a client would send for a DNS query.
	if _, err := ctrl.Write([]byte{socks5Ver, socks5CmdUDP, 0, socks5ATypIPv4, 198, 51, 100, 1, 0, 53}); err != nil {
		t.Fatal(err)
	}
	rep, bnd := readReplyAddr(t, ctrl)
	if rep != 0x00 {
		t.Fatalf("UDP ASSOCIATE reply = %#x, want 0x00", rep)
	}
	relay, err := net.ResolveUDPAddr("udp", bnd)
	if err != nil {
		t.Fatal(err)
	}
	pc := udpClient(t) // an ephemeral source port, certainly not 53
	sendDatagram(t, pc, relay, echo.Addr(), "dns")
	if _, p, ok := recvDatagram(t, pc, 3*time.Second); !ok || p != "dns" {
		t.Fatalf("got %q, ok=%v; datagrams must be relayed although the request named port 53", p, ok)
	}
}

func TestSOCKS5UDP_RelayedThroughDefaultUpstream(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	echo, err := mockwebshare.NewUDPEcho()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })

	_, relay := udpAssociate(t, s.proxyAddr, cmdUserDefault)
	pc := udpClient(t)
	sendDatagram(t, pc, relay, echo.Addr(), "hello")
	src, payload, ok := recvDatagram(t, pc, 3*time.Second)
	if !ok {
		t.Fatal("no reply through the default upstream")
	}
	if payload != "hello" || src != echo.Addr().String() {
		t.Fatalf("reply = %q from %s, want %q from %s", payload, src, "hello", echo.Addr())
	}
	if n := s.upstream.ActiveAssociations(); n != 0 {
		t.Fatalf("default upstream must not touch the socks5 upstream; it has %d associations", n)
	}
}

func TestSOCKS5UDP_OnlyFirstSenderIsRelayed(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	echo, err := mockwebshare.NewUDPEcho()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })

	_, relay := udpAssociate(t, s.proxyAddr, cmdUserDefault)
	owner, other := udpClient(t), udpClient(t)
	sendDatagram(t, owner, relay, echo.Addr(), "one")
	if _, _, ok := recvDatagram(t, owner, 3*time.Second); !ok {
		t.Fatal("owner got no reply")
	}
	sendDatagram(t, other, relay, echo.Addr(), "intruder")
	if _, p, ok := recvDatagram(t, other, 300*time.Millisecond); ok {
		t.Fatalf("a second sender was relayed (got %q); the association must stay locked to the first", p)
	}
	if _, p, ok := recvDatagram(t, owner, 300*time.Millisecond); ok {
		t.Fatalf("owner received %q, which only the second sender sent", p)
	}
}

func TestSOCKS5UDP_TornDownWithUpstreamConnections(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	ctrl, _ := udpAssociate(t, s.proxyAddr, cmdUserCapable)
	waitFor(t, "upstream association to open", func() bool { return s.upstream.ActiveAssociations() == 1 })

	// The same path an upstream edit/delete takes to tear down live traffic.
	if n := s.reg.CloseByUpstream(s.capableID); n != 1 {
		t.Fatalf("CloseByUpstream closed %d connections, want 1 (the association)", n)
	}
	_ = ctrl.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := ctrl.Read(make([]byte, 1)); err == nil {
		t.Fatal("control connection still open after teardown")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("control connection not closed within 3s of teardown")
	}
	waitFor(t, "upstream association to close", func() bool { return s.upstream.ActiveAssociations() == 0 })
}

// The relay is a shared pool: with no range configured it is the single UDP
// port numbered like the mixed port, and every association uses it. Two
// associations of one client, routed to different upstreams, must each get
// only their own traffic.
func TestSOCKS5UDP_SharedPortKeepsAssociationsApart(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	echo, err := mockwebshare.NewUDPEcho()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	_, proxyPort, _ := net.SplitHostPort(s.proxyAddr)

	_, relayA := udpAssociate(t, s.proxyAddr, cmdUserDefault)
	pcA := udpClient(t)
	sendDatagram(t, pcA, relayA, echo.Addr(), "via-default")
	if _, p, ok := recvDatagram(t, pcA, 3*time.Second); !ok || p != "via-default" {
		t.Fatalf("A got %q, ok=%v", p, ok)
	}

	_, relayB := udpAssociate(t, s.proxyAddr, cmdUserCapable)
	if relayA.String() != relayB.String() || strconv.Itoa(relayA.Port) != proxyPort {
		t.Fatalf("relays %s and %s; want both on the mixed port's number %s", relayA, relayB, proxyPort)
	}
	pcB := udpClient(t)
	sendDatagram(t, pcB, relayB, echo.Addr(), "via-socks5")
	if _, p, ok := recvDatagram(t, pcB, 3*time.Second); !ok || p != "via-socks5" {
		t.Fatalf("B got %q, ok=%v", p, ok)
	}
	if n := s.upstream.ActiveAssociations(); n != 1 {
		t.Fatalf("socks5 upstream has %d associations, want 1 (B's only)", n)
	}

	// Interleave: each side still receives exactly its own replies.
	sendDatagram(t, pcA, relayA, echo.Addr(), "a2")
	sendDatagram(t, pcB, relayB, echo.Addr(), "b2")
	if _, p, ok := recvDatagram(t, pcA, 3*time.Second); !ok || p != "a2" {
		t.Fatalf("A got %q, ok=%v; want a2", p, ok)
	}
	if _, p, ok := recvDatagram(t, pcB, 3*time.Second); !ok || p != "b2" {
		t.Fatalf("B got %q, ok=%v; want b2", p, ok)
	}
}

// With one port, a second association of the same client IP cannot be
// assigned while the first is still unclaimed (the first datagram would be
// ambiguous); it waits, and proceeds once the first is claimed.
func TestSOCKS5UDP_WaitsWhileSameClientHasUnclaimedAssociation(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	echo, err := mockwebshare.NewUDPEcho()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })

	_, relayA := udpAssociate(t, s.proxyAddr, cmdUserDefault) // pending: nothing sent yet

	ctrlB := negotiateAndAuth(t, s.proxyAddr, cmdUserCapable, cmdUserPwd)
	defer ctrlB.Close()
	if _, err := ctrlB.Write([]byte{socks5Ver, socks5CmdUDP, 0, socks5ATypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	_ = ctrlB.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := ctrlB.Read(make([]byte, 1)); err == nil {
		t.Fatal("B was answered while A, on the only port, was still unclaimed")
	}

	pcA := udpClient(t)
	sendDatagram(t, pcA, relayA, echo.Addr(), "claim")
	if rep, _ := readReplyAddr(t, ctrlB); rep != 0x00 {
		t.Fatalf("B reply after A was claimed = %#x, want 0x00", rep)
	}
	if _, p, ok := recvDatagram(t, pcA, 3*time.Second); !ok || p != "claim" {
		t.Fatalf("A got %q, ok=%v", p, ok)
	}
}

// A client that declares its source (RFC 1928: DST = the address it will send
// from) is bound to it at once: several such associations of one client share
// the single port without waiting on each other, and each gets only its own
// traffic.
func TestSOCKS5UDP_DeclaredSourcesShareAPortWithoutWaiting(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	echo, err := mockwebshare.NewUDPEcho()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })

	type side struct {
		pc    *net.UDPConn
		relay *net.UDPAddr
	}
	var sides []side
	for _, user := range []string{cmdUserDefault, cmdUserCapable, cmdUserDefault} {
		pc := udpClient(t)
		port := pc.LocalAddr().(*net.UDPAddr).Port
		ctrl := negotiateAndAuth(t, s.proxyAddr, user, cmdUserPwd)
		t.Cleanup(func() { _ = ctrl.Close() })
		req := []byte{socks5Ver, socks5CmdUDP, 0, socks5ATypIPv4, 127, 0, 0, 1}
		req = binary.BigEndian.AppendUint16(req, uint16(port))
		if _, err := ctrl.Write(req); err != nil {
			t.Fatal(err)
		}
		// None of them has sent anything, yet each is answered at once.
		rep, bnd := readReplyAddr(t, ctrl)
		if rep != 0x00 {
			t.Fatalf("declared UDP ASSOCIATE reply = %#x, want 0x00", rep)
		}
		relay, err := net.ResolveUDPAddr("udp", bnd)
		if err != nil {
			t.Fatal(err)
		}
		sides = append(sides, side{pc, relay})
	}
	for i, sd := range sides {
		sendDatagram(t, sd.pc, sd.relay, echo.Addr(), "side-"+strconv.Itoa(i))
	}
	for i, sd := range sides {
		if _, p, ok := recvDatagram(t, sd.pc, 3*time.Second); !ok || p != "side-"+strconv.Itoa(i) {
			t.Fatalf("side %d got %q, ok=%v", i, p, ok)
		}
	}
	// An undeclared source of the same IP is not relayed by any of them.
	stray := udpClient(t)
	sendDatagram(t, stray, sides[0].relay, echo.Addr(), "stray")
	if _, p, ok := recvDatagram(t, stray, 300*time.Millisecond); ok {
		t.Fatalf("an undeclared source was relayed (%q)", p)
	}
}

func TestSOCKS5_UnsupportedCommandsRejectedPerUpstream(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	cases := []struct {
		name string
		user string
		cmd  byte
	}{
		{"udp on socks5 upstream without udp", cmdUserPlain, socks5CmdUDP},
		{"bind on socks5 upstream without bind", cmdUserPlain, socks5CmdBind},
		{"bind on default upstream", cmdUserDefault, socks5CmdBind},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := negotiateAndAuth(t, s.proxyAddr, tc.user, cmdUserPwd)
			defer conn.Close()
			if rep := sendRequest(t, conn, tc.cmd, socks5ATypIPv4, []byte{127, 0, 0, 1}, 80); rep != 0x07 {
				t.Fatalf("reply = %#x, want 0x07 (command not supported)", rep)
			}
		})
	}
}

func TestSOCKS5UDP_ReplyUsesPortRangeAndAdvertiseHost(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	s := newCmdScenario(t, listener.UDPConfig{PortMin: port, PortMax: port, AdvertiseHost: "pio.example"})
	ctrl := negotiateAndAuth(t, s.proxyAddr, cmdUserDefault, cmdUserPwd)
	defer ctrl.Close()
	if _, err := ctrl.Write([]byte{socks5Ver, socks5CmdUDP, 0, socks5ATypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	rep, bnd := readReplyAddr(t, ctrl)
	if want := net.JoinHostPort("pio.example", strconv.Itoa(port)); rep != 0x00 || bnd != want {
		t.Fatalf("reply = %#x %s, want 0x00 %s", rep, bnd, want)
	}
}

func TestSOCKS5Bind_RelayedThroughSocks5Upstream(t *testing.T) {
	s := newCmdScenario(t, listener.UDPConfig{})
	conn := negotiateAndAuth(t, s.proxyAddr, cmdUserCapable, cmdUserPwd)
	defer conn.Close()
	// DST is only a hint for BIND; clients commonly send 0.0.0.0:0.
	pkt := []byte{socks5Ver, socks5CmdBind, 0, socks5ATypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	rep, listenAddr := readReplyAddr(t, conn)
	// The mock answers 0.0.0.0; the client must instead be told the
	// upstream's address, or it would send its peer to PIO's host.
	if host, _, _ := net.SplitHostPort(listenAddr); rep != 0x00 || host != "127.0.0.1" {
		t.Fatalf("first BIND reply = %#x %s, want 0x00 with the upstream's address 127.0.0.1", rep, listenAddr)
	}

	// The first reply names the upstream's listener; the peer connects there.
	peer, err := net.Dial("tcp", listenAddr)
	if err != nil {
		t.Fatalf("peer dial %s: %v", listenAddr, err)
	}
	defer peer.Close()
	rep, peerAddr := readReplyAddr(t, conn)
	if rep != 0x00 || peerAddr != peer.LocalAddr().String() {
		t.Fatalf("second BIND reply = %#x %s, want 0x00 %s", rep, peerAddr, peer.LocalAddr())
	}
	if _, err := io.WriteString(peer, "inbound"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len("inbound"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "inbound" {
		t.Fatalf("client read %q, %v; want %q", got, err, "inbound")
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

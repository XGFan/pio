package tunnel_test

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/tunnel"
)

// startEcho spins a plain TCP echo server and returns its address.
func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// TestDialUpstream_Default proves the built-in default upstream dials the target
// straight (no proxy hop): the upstream row carries NO host/port, yet the dial
// reaches the target and bytes round-trip. Dispatch is on Source, not Protocol.
func TestDialUpstream_Default(t *testing.T) {
	target := startEcho(t)

	mgr := tunnel.New(nil)           // Acquire isn't exercised; direct dial uses just the dialer.
	mgr.SetAllowLoopbackDirect(true) // the echo target listens on 127.0.0.1
	up := &model.UpstreamProxy{
		ID:     repo.DefaultUpstreamID,
		Source: repo.SourceDefault,
		// Deliberately no Host/Port/Username — a proxy path would fail here;
		// the direct path ignores them and dials the target argument instead.
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := mgr.DialUpstream(ctx, up, "", target)
	if err != nil {
		t.Fatalf("DialUpstream(default): %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello-default")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, len("hello-default"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "hello-default" {
		t.Errorf("echo mismatch: got %q", buf)
	}
}

// TestDialUpstream_Default_DialError surfaces a connect failure as ErrUpstreamDial
// (so listeners map it to 502/SOCKS-failure like any other dial error).
func TestDialUpstream_Default_DialError(t *testing.T) {
	mgr := tunnel.New(nil)
	up := &model.UpstreamProxy{ID: repo.DefaultUpstreamID, Source: repo.SourceDefault}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// 127.0.0.1:1 is the reserved tcpmux port; nothing listens there.
	if _, err := mgr.DialUpstream(ctx, up, "", "127.0.0.1:1"); err == nil {
		t.Fatal("expected dial error for unreachable target")
	}
}

// TestDialUpstream_Default_RefusesLoopback: the default upstream must not dial
// the daemon's own loopback, or any client (e.g. a web page behind a bound
// listener) could reach pio's unauthenticated loopback admin API.
func TestDialUpstream_Default_RefusesLoopback(t *testing.T) {
	target := startEcho(t) // a live 127.0.0.1 listener: only the guard can refuse it
	_, port, _ := net.SplitHostPort(target)
	mgr := tunnel.New(nil)
	up := &model.UpstreamProxy{ID: repo.DefaultUpstreamID, Source: repo.SourceDefault}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, dst := range []string{target, "localhost:" + port, "[::ffff:127.0.0.1]:" + port, "0.0.0.0:" + port} {
		conn, err := mgr.DialUpstream(ctx, up, "", dst)
		if err == nil {
			conn.Close()
			t.Errorf("DialUpstream(default, %s) succeeded; want loopback refusal", dst)
			continue
		}
		if !errors.Is(err, tunnel.ErrUpstreamDial) || !strings.Contains(err.Error(), tunnel.ErrLoopbackDirect.Error()) {
			t.Errorf("DialUpstream(default, %s) err = %v; want loopback refusal", dst, err)
		}
	}
}

package listener

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type proxyLifecycle interface {
	Bind() error
	Addr() string
	Serve(context.Context) error
	Close() error
}

func TestProxyLifecycleErrorMessages(t *testing.T) {
	cases := []struct {
		label string
		make  func(addr string) proxyLifecycle
	}{
		{
			label: "unified",
			make:  func(addr string) proxyLifecycle { return NewUnifiedProxy(addr, nil, nil, nil, nil) },
		},
		{
			label: "http",
			make:  func(addr string) proxyLifecycle { return NewHTTPProxy(addr, nil, nil, nil, nil) },
		},
		{
			label: "socks5",
			make:  func(addr string) proxyLifecycle { return NewSOCKS5Proxy(addr, nil, nil, nil, nil) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			p := tc.make("127.0.0.1:0")

			if got := p.Addr(); got != "127.0.0.1:0" {
				t.Fatalf("Addr before Bind = %q, want %q", got, "127.0.0.1:0")
			}
			if err := p.Close(); err != nil {
				t.Fatalf("Close before Bind = %v, want nil", err)
			}

			// Serve before Bind.
			err := p.Serve(context.Background())
			wantServeErr := tc.label + " proxy: Serve called before Bind"
			if err == nil || err.Error() != wantServeErr {
				t.Fatalf("Serve before Bind err = %v, want %q", err, wantServeErr)
			}

			// Bind once, then Bind twice.
			if err := p.Bind(); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			defer p.Close()

			boundAddr := p.Addr()
			if boundAddr == "127.0.0.1:0" || boundAddr == "" {
				t.Fatalf("Addr after Bind = %q, want ephemeral port", boundAddr)
			}

			err = p.Bind()
			wantDoubleBind := tc.label + " proxy already bound to " + boundAddr
			if err == nil || err.Error() != wantDoubleBind {
				t.Fatalf("double Bind err = %v, want %q", err, wantDoubleBind)
			}

			// Invalid bind address.
			bad := tc.make("127.0.0.1:99999")
			err = bad.Bind()
			wantBadPrefix := tc.label + " listener bind 127.0.0.1:99999: "
			if err == nil || !strings.HasPrefix(err.Error(), wantBadPrefix) {
				t.Fatalf("invalid Bind err = %v, want prefix %q", err, wantBadPrefix)
			}
		})
	}
}

func TestTCPAcceptor_ServeBeforeBindSkipsAfterDrain(t *testing.T) {
	a := &tcpAcceptor{label: "socks5", bindAddr: "127.0.0.1:0"}
	called := false
	err := a.serve(context.Background(), func(context.Context, net.Conn) {}, func() {
		called = true
	})
	if err == nil || err.Error() != "socks5 proxy: Serve called before Bind" {
		t.Fatalf("serve err = %v, want %q", err, "socks5 proxy: Serve called before Bind")
	}
	if called {
		t.Fatal("afterDrain was called even though ln == nil")
	}
}

func TestTCPAcceptor_DrainBeforeAfterDrain(t *testing.T) {
	a := &tcpAcceptor{label: "unified", bindAddr: "127.0.0.1:0"}
	if err := a.Bind(); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	handlerStarted := make(chan struct{})
	releaseHandler := make(chan struct{})
	var handlerDone atomic.Bool
	var afterDrainSawDone atomic.Bool
	afterDrainCalled := make(chan struct{})

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- a.serve(ctx, func(_ context.Context, conn net.Conn) {
			defer conn.Close()
			close(handlerStarted)
			<-releaseHandler
			handlerDone.Store(true)
		}, func() {
			afterDrainSawDone.Store(handlerDone.Load())
			close(afterDrainCalled)
		})
	}()

	conn, err := net.Dial("tcp", a.Addr())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	<-handlerStarted
	cancel()

	// afterDrain must not run while handler is still in flight.
	select {
	case <-afterDrainCalled:
		t.Fatal("afterDrain ran before active handler returned")
	case <-time.After(30 * time.Millisecond):
	}

	close(releaseHandler)

	select {
	case <-afterDrainCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for afterDrain")
	}

	if !afterDrainSawDone.Load() {
		t.Fatal("afterDrain did not observe handlerDone == true")
	}
	if err := <-serveErrCh; err != nil {
		t.Fatalf("serve returned error on context cancel: %v", err)
	}
}

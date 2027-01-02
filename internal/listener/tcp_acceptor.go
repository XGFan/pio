package listener

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
)

// tcpAcceptor implements the shared TCP listener lifecycle (Bind, Addr, serve,
// Close) embedded by UnifiedProxy, HTTPProxy, and SOCKS5Proxy.
type tcpAcceptor struct {
	label    string
	bindAddr string
	ln       net.Listener
}

// Bind opens the TCP listener but does not start accepting. Safe to call once;
// subsequent calls error out.
func (a *tcpAcceptor) Bind() error {
	if a.ln != nil {
		return fmt.Errorf("%s proxy already bound to %s", a.label, a.ln.Addr())
	}
	ln, err := net.Listen("tcp", a.bindAddr)
	if err != nil {
		return fmt.Errorf("%s listener bind %s: %w", a.label, a.bindAddr, err)
	}
	a.ln = ln
	return nil
}

// Addr returns the bound address (or the configured bindAddr if not yet bound).
func (a *tcpAcceptor) Addr() string {
	if a.ln == nil {
		return a.bindAddr
	}
	return a.ln.Addr().String()
}

// serve runs the accept loop until ctx is cancelled or the listener closes.
// If afterDrain is non-nil, it is invoked only when bound and only after all
// accepted connection handlers have returned.
func (a *tcpAcceptor) serve(ctx context.Context, handle func(context.Context, net.Conn), afterDrain func()) error {
	if a.ln == nil {
		return fmt.Errorf("%s proxy: Serve called before Bind", a.label)
	}
	if afterDrain != nil {
		defer afterDrain() // runs after the handlers below have returned
	}
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			_ = a.ln.Close()
		case <-stopped:
		}
	}()

	var wg sync.WaitGroup
	for {
		conn, err := a.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			wg.Wait()
			return fmt.Errorf("accept: %w", err)
		}
		wg.Go(func() {
			handle(ctx, conn)
		})
	}
}

// Close stops accepting new connections; in-flight handlers continue.
func (a *tcpAcceptor) Close() error {
	if a.ln != nil {
		return a.ln.Close()
	}
	return nil
}

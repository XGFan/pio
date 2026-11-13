package cli

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/guofan/pio/internal/auth"
	"github.com/guofan/pio/internal/listener"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/tunnel"
)

// listenerSet is the unified-proxy listener lifecycle manager. The HTTP and
// SOCKS5 proxies share ONE port (protocol auto-detected per connection), so
// this manages a single listener. It supports:
//   - explicit Start / Stop (user-initiated on/off toggle)
//   - idempotent Stop that releases the socket fully ("不要不释放未使用端口")
//
// Bound listeners (PIO_BOUND_LISTENERS) ride the same lifecycle: Start binds
// them after the main listener, Stop closes them with it.
//
// Bind/port changes are applied while stopped and take effect on the next
// Start (settings are not editable while running). All transitions take the
// same mutex; concurrent Start/Stop calls serialize cleanly.
type listenerSet struct {
	mu       sync.Mutex
	mgr      *tunnel.Manager
	reg      *registry.ConnectionRegistry
	denyList *auth.DenyList
	udp      listener.UDPConfig
	bound    []boundListener

	// running is true iff proxy is bound and has a Serve goroutine alive.
	running bool

	proxy *listener.UnifiedProxy
	extra []*listener.UnifiedProxy // bound listeners, while running
	// done closes once every Serve goroutine (main + bound) has exited.
	done chan struct{}
}

// boundListener is one PIO_BOUND_LISTENERS entry: a listen address whose
// connections are all served as Username, without proxy authentication.
type boundListener struct {
	Addr     string
	Username string
}

// parseBoundListeners parses PIO_BOUND_LISTENERS: comma-separated
// "addr=username" entries, e.g. "0.0.0.0:8081=chrome-cdp". Empty means none.
// Whether the user exists is not checked: users are runtime data, and an
// unknown bound user only fails that listener's connections.
func parseBoundListeners(s string) ([]boundListener, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []boundListener
	seen := map[string]bool{}
	for _, entry := range strings.Split(s, ",") {
		addr, user, ok := strings.Cut(strings.TrimSpace(entry), "=")
		addr, user = strings.TrimSpace(addr), strings.TrimSpace(user)
		if !ok || user == "" {
			return nil, fmt.Errorf("entry %q is not addr=username", entry)
		}
		_, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %v", entry, err)
		}
		if port, err := strconv.Atoi(portStr); err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("entry %q: port must be 1-65535", entry)
		}
		if seen[addr] {
			return nil, fmt.Errorf("address %s is listed twice", addr)
		}
		seen[addr] = true
		out = append(out, boundListener{Addr: addr, Username: user})
	}
	return out, nil
}

// Start binds the unified listener on the supplied address and spawns its
// Serve goroutine. Idempotent on the (running && same addr) case.
func (l *listenerSet) Start(ctx context.Context, bind string, port int) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.running {
		// Already running on this addr → no-op. To change the address, stop the
		// proxy first; the next Start binds the new settings.
		if l.proxy.Addr() == fmt.Sprintf("%s:%d", bind, port) {
			return nil
		}
		return fmt.Errorf("listenerSet: already running on a different address; stop the proxy first")
	}

	p, err := bindOne(l.mgr, l.reg, l.denyList, l.udp, bind, port)
	if err != nil {
		return err
	}
	// All or nothing: a bound listener that can't bind fails the Start, so
	// Status never reports running with a bound port silently missing.
	var extra []*listener.UnifiedProxy
	for _, b := range l.bound {
		// No deny list: a ban earned on the main port must not cut off the
		// bound clients, and the bound port has no auth failures to count.
		bp := listener.NewUnifiedProxy(b.Addr, l.mgr, l.reg, nil, nil)
		bp.SetBoundUser(b.Username)
		if err := bp.Bind(); err != nil {
			_ = p.Close()
			for _, e := range extra {
				_ = e.Close()
			}
			return fmt.Errorf("bound listener bind %s: %w", b.Addr, err)
		}
		extra = append(extra, bp)
	}
	l.proxy = p
	l.extra = extra
	l.spawnServeLocked(ctx)
	l.running = true
	return nil
}

// Stop closes the listener (releasing the kernel socket) and waits for its
// Serve goroutine to exit. Safe to call when already stopped.
func (l *listenerSet) Stop() {
	l.mu.Lock()
	p := l.proxy
	extra := l.extra
	done := l.done
	l.running = false
	l.proxy = nil
	l.extra = nil
	l.done = nil
	l.mu.Unlock()

	if p != nil {
		_ = p.Close()
	}
	for _, e := range extra {
		_ = e.Close()
	}
	if done != nil {
		<-done
	}
}

// Status returns the running flag and the bound address (empty when stopped),
// snapshotted under the mutex so both values are consistent.
func (l *listenerSet) Status() (running bool, proxyAddr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.running {
		return false, ""
	}
	return true, l.proxy.Addr()
}

// spawnServeLocked must be called with l.mu held. Replaces any stale done
// channel with a fresh one and starts the Serve loops.
func (l *listenerSet) spawnServeLocked(ctx context.Context) {
	done := make(chan struct{})
	l.done = done
	var wg sync.WaitGroup
	for _, p := range append([]*listener.UnifiedProxy{l.proxy}, l.extra...) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = p.Serve(ctx)
		}()
	}
	go func() {
		wg.Wait()
		close(done)
	}()
}

// bindOne constructs and Bind()s a unified listener. On failure the socket is
// not leaked (Bind closes nothing it didn't open).
func bindOne(mgr *tunnel.Manager, reg *registry.ConnectionRegistry, denyList *auth.DenyList,
	udp listener.UDPConfig, bind string, port int,
) (*listener.UnifiedProxy, error) {
	p := listener.NewUnifiedProxy(fmt.Sprintf("%s:%d", bind, port), mgr, reg, denyList, nil)
	p.SetUDPConfig(udp)
	if err := p.Bind(); err != nil {
		return nil, fmt.Errorf("proxy listener bind %s:%d: %w", bind, port, err)
	}
	return p, nil
}

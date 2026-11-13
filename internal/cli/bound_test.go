package cli

import (
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/guofan/pio/internal/auth"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/tunnel"
)

func TestParseBoundListeners(t *testing.T) {
	got, err := parseBoundListeners(" 0.0.0.0:8081=chrome-cdp , [::1]:9000 = saver ")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := []boundListener{{"0.0.0.0:8081", "chrome-cdp"}, {"[::1]:9000", "saver"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if got, err := parseBoundListeners("  "); err != nil || got != nil {
		t.Fatalf("empty: got %+v, %v; want nil, nil", got, err)
	}
	for _, bad := range []string{
		"x", "0.0.0.0:8081", ":0=u", "a:1=", "a:99999=u", "nohost=u",
		"0.0.0.0:8081=a,0.0.0.0:8081=b", "0.0.0.0:8081=a,",
	} {
		if got, err := parseBoundListeners(bad); err == nil {
			t.Errorf("parseBoundListeners(%q) = %+v, nil; want error", bad, got)
		}
	}
}

// freePort returns a port that was free a moment ago.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestListenerSet_BoundLifecycle: bound listeners start and stop with the
// main listener and release their sockets; a bound address that can't be
// bound fails Start and leaves nothing bound.
func TestListenerSet_BoundLifecycle(t *testing.T) {
	mgr := tunnel.New(routing.NewCore(nil, nil))
	mainPort, boundPort := freePort(t), freePort(t)
	boundAddr := "127.0.0.1:" + strconv.Itoa(boundPort)
	l := &listenerSet{
		mgr: mgr, reg: registry.New(), denyList: auth.New(nil),
		bound: []boundListener{{Addr: boundAddr, Username: "u"}},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := l.Start(ctx, "127.0.0.1", mainPort); err != nil {
		t.Fatalf("Start: %v", err)
	}
	c, err := net.Dial("tcp", boundAddr)
	if err != nil {
		t.Fatalf("bound listener not accepting: %v", err)
	}
	c.Close()
	l.Stop()
	for _, addr := range []string{boundAddr, "127.0.0.1:" + strconv.Itoa(mainPort)} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("after Stop, %s still held: %v", addr, err)
		}
		ln.Close()
	}

	// Occupy the bound address: Start must fail and release the main port.
	blocker, err := net.Listen("tcp", boundAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	if err := l.Start(ctx, "127.0.0.1", mainPort); err == nil {
		l.Stop()
		t.Fatal("Start succeeded with the bound address taken")
	}
	if running, _ := l.Status(); running {
		t.Fatal("Status reports running after a failed Start")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(mainPort))
	if err != nil {
		t.Fatalf("failed Start leaked the main port: %v", err)
	}
	ln.Close()
}

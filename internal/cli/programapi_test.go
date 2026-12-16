package cli

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseAPIPort(t *testing.T) {
	got, err := parseAPIPort("")
	if err != nil || got != 9091 {
		t.Fatalf("empty = (%d, %v), want (9091, nil)", got, err)
	}
	got, err = parseAPIPort(" 9100 ")
	if err != nil || got != 9100 {
		t.Fatalf("9100 = (%d, %v), want (9100, nil)", got, err)
	}
	for _, bad := range []string{"0", "-1", "65536", "abc"} {
		if _, err := parseAPIPort(bad); err == nil {
			t.Errorf("parseAPIPort(%q) succeeded, want error", bad)
		}
	}
}

func TestProgramAPIAddr(t *testing.T) {
	for bind, want := range map[string]string{
		"":          "127.0.0.1:9091",
		" 0.0.0.0 ": "0.0.0.0:9091",
		"::":        "[::]:9091",
	} {
		if got, err := programAPIAddr(bind, 9091); err != nil || got != want {
			t.Errorf("programAPIAddr(%q) = (%q, %v), want %q", bind, got, err, want)
		}
	}
	if _, err := programAPIAddr("0.0.0.0:9091", 9091); err == nil {
		t.Error("host:port accepted, want error")
	}
}

// TestRunProgramAPIBind boots the daemon in both deployment modes: a bare
// `piod run` (the Mac app) keeps the program API on loopback, and the
// container's API_BIND=0.0.0.0 opens it to every interface.
func TestRunProgramAPIBind(t *testing.T) {
	for _, tc := range []struct{ name, bind, host string }{
		{"local default", "", "127.0.0.1"},
		{"container", "0.0.0.0", "0.0.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := strconv.Itoa(freePort(t))
			t.Setenv("API_PORT", port)
			t.Setenv("API_BIND", tc.bind)
			var stdout, stderr lockedBuffer
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			args := []string{"run", "--data-dir", t.TempDir()}
			done := make(chan int, 1)
			go func() { done <- Run(ctx, args, Deps{Stdout: &stdout, Stderr: &stderr}) }()

			want := "piod program api: http://" + net.JoinHostPort(tc.host, port) + "\n"
			deadline := time.Now().Add(10 * time.Second)
			for !strings.Contains(stdout.String(), want) {
				select {
				case code := <-done:
					t.Fatalf("run exited %d before binding\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
				case <-time.After(20 * time.Millisecond):
				}
				if time.Now().After(deadline) {
					t.Fatalf("no %q in stdout: %s", want, stdout.String())
				}
			}
			conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
			if err != nil {
				t.Fatalf("dial program api: %v", err)
			}
			_ = conn.Close()

			cancel()
			if code := <-done; code != 0 {
				t.Fatalf("run exited %d, want 0\nstderr: %s", code, stderr.String())
			}
		})
	}
}

// lockedBuffer is a bytes.Buffer safe for the daemon's writers and the test's reads.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

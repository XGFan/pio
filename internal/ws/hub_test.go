package ws

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func newTestHubServer(t *testing.T) (*Hub, *httptest.Server, string) {
	t.Helper()
	hub := NewHub(slog.New(slog.NewTextHandler(io.Discard, nil)))
	mux := http.NewServeMux()
	mux.Handle("/api/v1/events", hub)
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		hub.Close()
		srv.Close()
	})
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/events"
	return hub, srv, wsURL
}

func assertReceivesEvent(t *testing.T, hub *Hub, conn *websocket.Conn) {
	t.Helper()
	hub.Broadcast("settings_updated", map[string]any{"ok": true})
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ev Event
	if err := conn.ReadJSON(&ev); err != nil {
		t.Fatalf("ReadJSON: %v", err)
	}
	if ev.Type != "settings_updated" {
		t.Fatalf("expected event type settings_updated, got %q", ev.Type)
	}
}

func TestHubOrigin_NoOriginAllowed(t *testing.T) {
	hub, _, wsURL := newTestHubServer(t)

	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("expected upgrade without Origin to succeed, got err=%v resp=%v", err, resp)
	}
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}

	assertReceivesEvent(t, hub, conn)
}

func TestHubOrigin_SameOriginAllowed(t *testing.T) {
	hub, srv, wsURL := newTestHubServer(t)

	headers := http.Header{}
	headers.Set("Origin", srv.URL)

	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, headers)
	if err != nil {
		t.Fatalf("expected same-origin upgrade to succeed, got err=%v resp=%v", err, resp)
	}
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}

	assertReceivesEvent(t, hub, conn)
}

func TestHubOrigin_CrossOriginRejected(t *testing.T) {
	_, srv, wsURL := newTestHubServer(t)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	cases := []struct {
		name   string
		origin string
	}{
		{name: "different host", origin: "http://inert-marker.invalid"},
		{name: "https different host", origin: "https://evil.example"},
		{name: "same host different port", origin: "http://" + u.Hostname() + ":1"},
		{name: "malformed origin", origin: "://bad-origin"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			headers.Set("Origin", tc.origin)

			conn, resp, err := websocket.DefaultDialer.Dial(wsURL, headers)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("expected upgrade with Origin=%q to fail, but succeeded", tc.origin)
			}
			if resp == nil {
				t.Fatalf("expected HTTP response on rejected upgrade, got nil (err=%v)", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("expected 403 Forbidden for Origin=%q, got %d", tc.origin, resp.StatusCode)
			}
		})
	}
}

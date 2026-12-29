package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/guofan/pio/internal/api"
	"github.com/guofan/pio/internal/auth"
	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
)

func subKey() []byte {
	k := make([]byte, crypto.MasterKeySize)
	for i := range k {
		k[i] = byte(i + 5)
	}
	return k
}

func seedSubUpstream(t *testing.T, db *store.DBHandle, mk []byte, id, displayName string) {
	t.Helper()
	ctx := context.Background()
	keyID, err := repo.InsertApiKey(ctx, db.DB, mk, "L-"+id, "sk_"+id)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := crypto.Encrypt(mk, []byte("uppw"), crypto.ColumnAAD("upstream_proxies.encrypted_password"))
	if _, err := db.DB.ExecContext(ctx,
		`INSERT INTO upstream_proxies
			(id, source_api_key_id, host, port, username, encrypted_password, protocol,
			 display_name, country_code, last_seen_at)
		 VALUES (?, ?, '127.0.0.1', 9000, 'u', ?, 'http', ?, 'US', datetime('now'))`,
		id, keyID, enc, displayName); err != nil {
		t.Fatal(err)
	}
}

// buildSubServer seeds a subscription-enabled daemon with one routable proxy
// (US-A-01) and a duplicate-named pair (DUP) that is ambiguous — so only
// US-A-01 should appear in the subscription.
func buildSubServer(t *testing.T, enabled bool, universalPwd string) http.Handler {
	t.Helper()
	return buildSubServerWithTrustedProxies(t, enabled, universalPwd, nil)
}

func buildSubServerWithTrustedProxies(t *testing.T, enabled bool, universalPwd string, trusted []netip.Prefix) http.Handler {
	t.Helper()
	ctx := context.Background()
	db := store.MustOpenInMemoryTest(t)
	t.Cleanup(func() { _ = db.Close() })
	mk := subKey()

	st, err := repo.LoadSettings(ctx, db.DB)
	if err != nil {
		t.Fatal(err)
	}
	st.SubscriptionEnabled = enabled
	st.SubscriptionHost = "proxy.example.com"
	st.ProxyPort = 8080
	if err := repo.UpdateSettings(ctx, db.DB, st); err != nil {
		t.Fatal(err)
	}
	if universalPwd != "" {
		if err := repo.SetUniversalProxyPassword(ctx, db.DB, mk, universalPwd); err != nil {
			t.Fatal(err)
		}
	}

	seedSubUpstream(t, db, mk, "aaaaaaaaaaaaaaaa", "US-A-01")
	seedSubUpstream(t, db, mk, "cccccccccccccccc", "DUP")
	seedSubUpstream(t, db, mk, "dddddddddddddddd", "DUP")

	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	return api.New(api.Deps{
		DB:             db.DB,
		MasterKey:      mk,
		Core:           core,
		DenyList:       auth.New(nil),
		TrustedProxies: trusted,
	}).Handler()
}

// TestSubscription_BruteForceBanned confirms the public endpoint is protected
// by the shared per-IP deny-list: after 10 failed password attempts the IP is
// banned (403) instead of getting another 401 oracle.
func TestSubscription_BruteForceBanned(t *testing.T) {
	h := buildSubServer(t, true, "masterpw")
	const ip = "203.0.113.7:5555"

	for i := 0; i < 10; i++ {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/subscription?password=wrong", nil)
		req.RemoteAddr = ip
		h.ServeHTTP(rr, req)
		if rr.Code != 401 {
			t.Fatalf("attempt %d: status %d, want 401", i+1, rr.Code)
		}
	}
	// 11th request from the now-banned IP is refused before the compare.
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/subscription?password=wrong", nil)
	req.RemoteAddr = ip
	h.ServeHTTP(rr, req)
	if rr.Code != 403 {
		t.Fatalf("post-ban status = %d, want 403", rr.Code)
	}
	// Even the CORRECT password is refused while banned (the gate is first).
	rr2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
	req2.RemoteAddr = ip
	h.ServeHTTP(rr2, req2)
	if rr2.Code != 403 {
		t.Fatalf("banned IP with correct password = %d, want 403", rr2.Code)
	}
}

func TestSubscription_RoutableProxiesOnly(t *testing.T) {
	h := buildSubServer(t, true, "masterpw")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil))

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	body := rr.Body.String()

	want := "socks://US-A-01:masterpw@proxy.example.com:8080#US-A-01"
	if !strings.Contains(body, want) {
		t.Errorf("body missing routable line.\n got: %q\nwant substring: %q", body, want)
	}
	if strings.Contains(body, "DUP") {
		t.Error("ambiguous (duplicate display name) upstream leaked into subscription")
	}
	// Exactly one routable proxy → exactly one non-empty line.
	lines := strings.FieldsFunc(body, func(r rune) bool { return r == '\n' })
	if len(lines) != 1 {
		t.Errorf("got %d lines, want 1: %q", len(lines), lines)
	}
}

// TestSubscription_TypeParam verifies the ?type= scheme switch: http yields
// http:// lines, while socks/socks5/empty/unknown all yield the historical
// socks:// lines pointing at the same authority.
func TestSubscription_TypeParam(t *testing.T) {
	h := buildSubServer(t, true, "masterpw")

	cases := []struct {
		query string
		want  string
	}{
		{"/subscription?password=masterpw", "socks://US-A-01:masterpw@proxy.example.com:8080#US-A-01"},
		{"/subscription?password=masterpw&type=socks", "socks://US-A-01:masterpw@proxy.example.com:8080#US-A-01"},
		{"/subscription?password=masterpw&type=socks5", "socks://US-A-01:masterpw@proxy.example.com:8080#US-A-01"},
		{"/subscription?password=masterpw&type=HTTP", "http://US-A-01:masterpw@proxy.example.com:8080#US-A-01"},
		{"/subscription?password=masterpw&type=http", "http://US-A-01:masterpw@proxy.example.com:8080#US-A-01"},
		{"/subscription?password=masterpw&type=bogus", "socks://US-A-01:masterpw@proxy.example.com:8080#US-A-01"},
	}
	for _, tc := range cases {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, tc.query, nil))
		if rr.Code != 200 {
			t.Fatalf("%s → status %d, want 200", tc.query, rr.Code)
		}
		body := strings.TrimSpace(rr.Body.String())
		if body != tc.want {
			t.Errorf("%s → %q, want %q", tc.query, body, tc.want)
		}
	}
}

func TestSubscription_WrongPassword401(t *testing.T) {
	h := buildSubServer(t, true, "masterpw")
	for _, q := range []string{"/subscription?password=nope", "/subscription"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, q, nil))
		if rr.Code != 401 {
			t.Errorf("%s → status %d, want 401", q, rr.Code)
		}
	}
}

func TestSubscription_DisabledReturns404(t *testing.T) {
	h := buildSubServer(t, false, "masterpw") // subscription disabled
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil))
	if rr.Code != 404 {
		t.Fatalf("disabled subscription → status %d, want 404", rr.Code)
	}
}

func TestSubscription_NoUniversalPasswordReturns404(t *testing.T) {
	h := buildSubServer(t, true, "") // enabled but no universal password
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/subscription?password=anything", nil))
	if rr.Code != 404 {
		t.Fatalf("no universal password → status %d, want 404", rr.Code)
	}
}

func TestSubscriptionURL_BuiltFromRequestHost(t *testing.T) {
	h := buildSubServer(t, true, "masterpw")
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/subscription-url", nil)
	req.Host = "panel.example.com"
	h.ServeHTTP(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	var out struct {
		Enabled bool   `json:"enabled"`
		URL     string `json:"url"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Enabled {
		t.Fatal("enabled = false, want true")
	}
	want := "http://panel.example.com/subscription?password=masterpw"
	if out.URL != want {
		t.Errorf("url = %q, want %q", out.URL, want)
	}
}

func TestSubscriptionURL_DisabledReturnsEmpty(t *testing.T) {
	h := buildSubServer(t, false, "masterpw")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/subscription-url", nil))
	var out struct {
		Enabled bool   `json:"enabled"`
		URL     string `json:"url"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if out.Enabled || out.URL != "" {
		t.Errorf("disabled → {enabled:%v url:%q}, want {false, \"\"}", out.Enabled, out.URL)
	}
}

// TestSubscription_TrustedProxyIsolatesClientIP verifies that behind a trusted
// reverse proxy, 10 failures from one X-Forwarded-For client ban only that
// client while a different client behind the same proxy peer still gets 200.
func TestSubscription_TrustedProxyIsolatesClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}
	h := buildSubServerWithTrustedProxies(t, true, "masterpw", trusted)
	const proxyPeer = "10.42.0.5:44321"

	for i := 0; i < 10; i++ {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/subscription?password=wrong", nil)
		req.RemoteAddr = proxyPeer
		req.Header.Set("X-Forwarded-For", "198.51.100.1")
		h.ServeHTTP(rr, req)
		if rr.Code != 401 {
			t.Fatalf("attempt %d: status = %d, want 401", i+1, rr.Code)
		}
	}

	// Attacker IP is banned even with the correct password.
	rrAttacker := httptest.NewRecorder()
	reqAttacker := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
	reqAttacker.RemoteAddr = proxyPeer
	reqAttacker.Header.Set("X-Forwarded-For", "198.51.100.1")
	h.ServeHTTP(rrAttacker, reqAttacker)
	if rrAttacker.Code != 403 {
		t.Fatalf("banned XFF client status = %d, want 403", rrAttacker.Code)
	}

	// Legitimate client behind the same trusted proxy peer still succeeds.
	rrLegit := httptest.NewRecorder()
	reqLegit := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
	reqLegit.RemoteAddr = proxyPeer
	reqLegit.Header.Set("X-Forwarded-For", "203.0.113.2")
	h.ServeHTTP(rrLegit, reqLegit)
	if rrLegit.Code != 200 {
		t.Fatalf("legitimate XFF client status = %d, want 200; body=%q", rrLegit.Code, rrLegit.Body.String())
	}
}

// TestSubscription_UntrustedPeerIgnoresXFF verifies that when TrustedProxies
// is empty or the TCP peer is outside the trusted CIDRs, X-Forwarded-For is
// ignored so attackers cannot spoof rotating headers to bypass rate limiting.
func TestSubscription_UntrustedPeerIgnoresXFF(t *testing.T) {
	cases := []struct {
		name    string
		trusted []netip.Prefix
		peer    string
	}{
		{
			name:    "empty trusted proxies",
			trusted: nil,
			peer:    "10.42.0.5:44321",
		},
		{
			name:    "peer outside trusted CIDR",
			trusted: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")},
			peer:    "192.168.2.50:44321",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := buildSubServerWithTrustedProxies(t, true, "masterpw", tc.trusted)

			for i := 0; i < 10; i++ {
				rr := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/subscription?password=wrong", nil)
				req.RemoteAddr = tc.peer
				// Rotate spoofed XFF on every attempt.
				req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
				h.ServeHTTP(rr, req)
				if rr.Code != 401 {
					t.Fatalf("attempt %d: status = %d, want 401", i+1, rr.Code)
				}
			}

			// 11th request with a fresh spoofed XFF is still banned by peer IP.
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
			req.RemoteAddr = tc.peer
			req.Header.Set("X-Forwarded-For", "203.0.113.99")
			h.ServeHTTP(rr, req)
			if rr.Code != 403 {
				t.Fatalf("untrusted peer with spoofed XFF status = %d, want 403", rr.Code)
			}
		})
	}
}

// TestSubscription_TrustedProxyRightToLeftXFF verifies right-to-left traversal:
// forged leftmost X-Forwarded-For values are ignored, trusted proxy hops are
// skipped, IPv4-mapped IPv6 peers match IPv4 CIDRs, and malformed/missing
// headers fall back safely to the direct peer IP.
func TestSubscription_TrustedProxyRightToLeftXFF(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}

	t.Run("forged leftmost XFF does not bypass ban", func(t *testing.T) {
		h := buildSubServerWithTrustedProxies(t, true, "masterpw", trusted)
		const proxyPeer = "10.42.0.5:44321"

		for i := 0; i < 10; i++ {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/subscription?password=wrong", nil)
			req.RemoteAddr = proxyPeer
			// Attacker rotates forged leftmost IP while Traefik appends real client IP.
			req.Header.Set("X-Forwarded-For", fmt.Sprintf("1.2.3.%d, 198.51.100.1", i+1))
			h.ServeHTTP(rr, req)
			if rr.Code != 401 {
				t.Fatalf("attempt %d: status = %d, want 401", i+1, rr.Code)
			}
		}

		// Real client IP (198.51.100.1) is banned even with a new forged leftmost IP.
		rrAttacker := httptest.NewRecorder()
		reqAttacker := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
		reqAttacker.RemoteAddr = proxyPeer
		reqAttacker.Header.Set("X-Forwarded-For", "9.9.9.9, 198.51.100.1")
		h.ServeHTTP(rrAttacker, reqAttacker)
		if rrAttacker.Code != 403 {
			t.Fatalf("real client status = %d, want 403", rrAttacker.Code)
		}

		// The forged leftmost IP (1.2.3.1) was never banned.
		rrForged := httptest.NewRecorder()
		reqForged := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
		reqForged.RemoteAddr = proxyPeer
		reqForged.Header.Set("X-Forwarded-For", "1.2.3.1")
		h.ServeHTTP(rrForged, reqForged)
		if rrForged.Code != 200 {
			t.Fatalf("forged IP status = %d, want 200", rrForged.Code)
		}
	})

	t.Run("skips multiple trusted proxy hops and handles IPv4-mapped IPv6 peer", func(t *testing.T) {
		h := buildSubServerWithTrustedProxies(t, true, "masterpw", trusted)
		const mappedPeer = "[::ffff:10.42.0.5]:44321"

		for i := 0; i < 10; i++ {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/subscription?password=wrong", nil)
			req.RemoteAddr = mappedPeer
			req.Header.Set("X-Forwarded-For", "198.51.100.55, 10.42.0.9")
			h.ServeHTTP(rr, req)
			if rr.Code != 401 {
				t.Fatalf("attempt %d: status = %d, want 401", i+1, rr.Code)
			}
		}

		rrBanned := httptest.NewRecorder()
		reqBanned := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
		reqBanned.RemoteAddr = mappedPeer
		reqBanned.Header.Set("X-Forwarded-For", "198.51.100.55")
		h.ServeHTTP(rrBanned, reqBanned)
		if rrBanned.Code != 403 {
			t.Fatalf("client behind multi-hop trusted proxy status = %d, want 403", rrBanned.Code)
		}

		rrOther := httptest.NewRecorder()
		reqOther := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
		reqOther.RemoteAddr = mappedPeer
		reqOther.Header.Set("X-Forwarded-For", "203.0.113.55, 10.42.0.9")
		h.ServeHTTP(rrOther, reqOther)
		if rrOther.Code != 200 {
			t.Fatalf("other client status = %d, want 200", rrOther.Code)
		}
	})

	t.Run("malformed or all-trusted XFF falls back to peer IP", func(t *testing.T) {
		h := buildSubServerWithTrustedProxies(t, true, "masterpw", trusted)
		const proxyPeer = "10.42.0.7:44321"

		for i := 0; i < 10; i++ {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/subscription?password=wrong", nil)
			req.RemoteAddr = proxyPeer
			if i%2 == 0 {
				req.Header.Set("X-Forwarded-For", "203.0.113.1, not-an-ip")
			} else {
				req.Header.Set("X-Forwarded-For", "10.42.0.8")
			}
			h.ServeHTTP(rr, req)
			if rr.Code != 401 {
				t.Fatalf("attempt %d: status = %d, want 401", i+1, rr.Code)
			}
		}

		// Peer IP itself is now banned when XFF is missing.
		rrPeer := httptest.NewRecorder()
		reqPeer := httptest.NewRequest(http.MethodGet, "/subscription?password=masterpw", nil)
		reqPeer.RemoteAddr = proxyPeer
		h.ServeHTTP(rrPeer, reqPeer)
		if rrPeer.Code != 403 {
			t.Fatalf("peer fallback status = %d, want 403", rrPeer.Code)
		}
	})
}

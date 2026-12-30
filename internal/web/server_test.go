package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/guofan/pio/internal/auth"
)

// stubAPIHandler stands in for api.Server.Handler(). Returns 200 + body so
// tests can prove the request actually reached the inner handler.
func stubAPIHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})
}

func newTestServer(t *testing.T, password string) *Server {
	t.Helper()
	srv, err := New(Options{
		Bind:       "127.0.0.1:0",
		Password:   password,
		APIHandler: stubAPIHandler(`[]`),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv
}

// loginAndCookie posts /web/api/login with the given password and returns
// the session cookie, asserting a 200 response.
func loginAndCookie(t *testing.T, h http.Handler, password string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"password": password})
	req := httptest.NewRequest("POST", "/web/api/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: got %d, body=%q", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	t.Fatal("login: no session cookie set")
	return nil
}

func TestRequireAuthAPI_NoCookie401(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRequireAuthAPI_GoodCookie200(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	cookie := loginAndCookie(t, h, "secret")

	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "[]" {
		t.Fatalf("expected inner handler body, got %q", rec.Body.String())
	}
}

func TestRequireAuthAPI_StaleCookie401(t *testing.T) {
	srv := newTestServer(t, "secret")
	// Force the cookie to validate as stale by issuing the session under a
	// clock the test controls, then advancing past the TTL.
	clock := time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC)
	srv.sessions.now = func() time.Time { return clock }

	tok, _ := srv.sessions.Issue()
	h := srv.handler()

	// Travel past TTL.
	srv.sessions.now = func() time.Time { return clock.Add(48 * time.Hour) }

	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on stale cookie, got %d", rec.Code)
	}
}

func TestLogin_BadPassword401(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	body, _ := json.Marshal(map[string]string{"password": "wrong"})
	req := httptest.NewRequest("POST", "/web/api/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad password, got %d", rec.Code)
	}
	// And no cookie set.
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			t.Fatal("session cookie set on bad password")
		}
	}
}

func TestLogout_RevokesSession(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	cookie := loginAndCookie(t, h, "secret")

	// Authed call works before logout.
	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pre-logout: expected 200, got %d", rec.Code)
	}

	// Logout.
	req = httptest.NewRequest("POST", "/web/api/logout", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout: expected 200, got %d", rec.Code)
	}

	// Same cookie should now be rejected.
	req = httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("post-logout: expected 401, got %d", rec.Code)
	}
}

func TestRootRedirect_Unauth(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/login" {
		t.Fatalf("expected redirect to /login, got %q", loc)
	}
}

func TestRootRedirect_Authed(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()
	cookie := loginAndCookie(t, h, "secret")

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/app" {
		t.Fatalf("expected redirect to /app, got %q", loc)
	}
}

func TestAppRoute_RequiresAuth(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	req := httptest.NewRequest("GET", "/app", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/login" {
		t.Fatalf("expected redirect to /login, got %q", loc)
	}

	cookie := loginAndCookie(t, h, "secret")
	req = httptest.NewRequest("GET", "/app", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authed /app: expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "PIO") {
		t.Fatal("authed /app did not serve index.html")
	}
}

func TestLoginAndAssets_UnauthOK(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	for _, path := range []string{"/login", "/assets/style.css", "/assets/app.js", "/assets/theme.js"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: expected 200, got %d", path, rec.Code)
		}
	}
}

func TestFaviconServedAndLinked(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	// Favicon must be reachable without auth — the login page references it.
	req := httptest.NewRequest("GET", "/assets/favicon.png", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/assets/favicon.png: expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "image/png") {
		t.Errorf("/assets/favicon.png: expected image/png, got %q", ct)
	}

	// login.html links the favicon (unauth).
	req = httptest.NewRequest("GET", "/login", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `href="/assets/favicon.png"`) {
		t.Error("login.html does not link favicon")
	}

	// index.html (served at /app behind auth) links the favicon too.
	cookie := loginAndCookie(t, h, "secret")
	req = httptest.NewRequest("GET", "/app", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `href="/assets/favicon.png"`) {
		t.Error("index.html does not link favicon")
	}
}

func TestDocumentLanguageAndEnglishLabels(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	// login.html declares lang="en".
	req := httptest.NewRequest("GET", "/login", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/login: expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `<html lang="en">`) {
		t.Error("login.html does not declare <html lang=\"en\">")
	}

	// index.html (served at /app behind auth) declares lang="en".
	cookie := loginAndCookie(t, h, "secret")
	req = httptest.NewRequest("GET", "/app", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/app: expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `<html lang="en">`) {
		t.Error("index.html does not declare <html lang=\"en\">")
	}

	// app.js uses English 'Show'/'Hide' rather than untranslated '查看'.
	req = httptest.NewRequest("GET", "/assets/app.js", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/assets/app.js: expected 200, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "查看") {
		t.Error("app.js still contains untranslated Chinese label '查看'")
	}
}

func TestStickyHeaderScrollPadding(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	req := httptest.NewRequest("GET", "/assets/style.css", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/assets/style.css: expected 200, got %d", rec.Code)
	}
	css := rec.Body.String()
	want := "scroll-padding-top: calc(var(--joy-header) + var(--joy-space-4));"
	if !strings.Contains(css, want) {
		t.Errorf("/assets/style.css missing %q for sticky .topbar focus clearance", want)
	}
}

func TestNew_ValidatesOptions(t *testing.T) {
	cases := []struct {
		name string
		opts Options
	}{
		{"missing bind", Options{Password: "x", APIHandler: stubAPIHandler("")}},
		{"missing password", Options{Bind: "127.0.0.1:0", APIHandler: stubAPIHandler("")}},
		{"missing handler", Options{Bind: "127.0.0.1:0", Password: "x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.opts); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

// --- forward-auth mode ------------------------------------------------------

func newForwardAuthServer(t *testing.T) *Server {
	t.Helper()
	srv, err := New(Options{
		Bind:                "127.0.0.1:0",
		AuthMode:            AuthModeForwardAuth,
		APIHandler:          stubAPIHandler(`[]`),
		SubscriptionHandler: stubAPIHandler(`sub`),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv
}

func TestForwardAuth_HeaderGrantsAPI(t *testing.T) {
	srv := newForwardAuthServer(t)
	h := srv.handler()

	// No header → 401.
	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no header: expected 401, got %d", rec.Code)
	}

	// With trusted header → 200, reaches inner handler.
	req = httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.Header.Set("Remote-Email", "alice@example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("with header: expected 200, got %d", rec.Code)
	}
	if rec.Body.String() != "[]" {
		t.Fatalf("expected inner handler body, got %q", rec.Body.String())
	}
}

func TestForwardAuth_EmptyHeaderRejected(t *testing.T) {
	srv := newForwardAuthServer(t)
	h := srv.handler()

	// Present but empty header is not proof of identity.
	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.Header.Set("Remote-Email", "")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty header: expected 401, got %d", rec.Code)
	}
}

func TestForwardAuth_SubscriptionStaysPublic(t *testing.T) {
	srv := newForwardAuthServer(t)
	h := srv.handler()

	// /subscription must remain reachable without the auth header.
	req := httptest.NewRequest("GET", "/subscription", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("subscription: expected 200, got %d", rec.Code)
	}
	if rec.Body.String() != "sub" {
		t.Fatalf("subscription: expected handler body, got %q", rec.Body.String())
	}
}

func TestForwardAuth_LoginRedirectsToApp(t *testing.T) {
	srv := newForwardAuthServer(t)
	h := srv.handler()

	// /login is a dead end in forward-auth mode — it must redirect to /app
	// rather than serve the (unusable) password form. True with or without the
	// trusted header; here without it, /app then 401s via its own gate.
	req := httptest.NewRequest("GET", "/login", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/app" {
		t.Fatalf("expected redirect to /app, got %q", loc)
	}
}

func TestLoginPage_PasswordMode(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	// Unauthenticated: serve the form (200, login.html body).
	req := httptest.NewRequest("GET", "/login", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unauth /login: expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "login-form") {
		t.Fatal("unauth /login did not serve login.html")
	}

	// Already authenticated: skip the form, redirect to /app.
	cookie := loginAndCookie(t, h, "secret")
	req = httptest.NewRequest("GET", "/login", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("authed /login: expected 302, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/app" {
		t.Fatalf("authed /login: expected redirect to /app, got %q", loc)
	}
}

func TestForwardAuth_RootRedirectsToApp(t *testing.T) {
	srv := newForwardAuthServer(t)
	h := srv.handler()

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Remote-Email", "alice@example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/app" {
		t.Fatalf("expected redirect to /app, got %q", loc)
	}

	// Without the header the HTML deny is a 401 (no local login page to use).
	req = httptest.NewRequest("GET", "/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth root: expected 401, got %d", rec.Code)
	}
}

func TestForwardAuth_LoginDisabled(t *testing.T) {
	srv := newForwardAuthServer(t)
	h := srv.handler()

	// Posting an empty password must NOT mint a session (guards the
	// empty-vs-empty constant-time match when no password is configured).
	body, _ := json.Marshal(map[string]string{"password": ""})
	req := httptest.NewRequest("POST", "/web/api/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	// 404 proves the mode guard fired (before any decode/compare), not an
	// incidental error path.
	if rec.Code != http.StatusNotFound {
		t.Fatalf("login must be disabled (404) in forward-auth mode, got %d", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			t.Fatal("session cookie set in forward-auth mode")
		}
	}
}

// TestPasswordMode_IgnoresTrustedHeader locks the mode branch: in password mode
// the forward-auth identity header must NOT grant access — only a valid cookie.
func TestPasswordMode_IgnoresTrustedHeader(t *testing.T) {
	srv := newTestServer(t, "secret") // default AuthModePassword
	h := srv.handler()

	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.Header.Set("Remote-Email", "attacker@example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("password mode must ignore the trusted header: expected 401, got %d", rec.Code)
	}
}

func TestForwardAuth_SessionStatusReflectsHeader(t *testing.T) {
	srv := newForwardAuthServer(t)
	h := srv.handler()

	req := httptest.NewRequest("GET", "/web/api/session", nil)
	req.Header.Set("Remote-Email", "alice@example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var got map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got["authenticated"] {
		t.Fatal("expected authenticated=true with trusted header")
	}
}

func TestForwardAuth_CustomHeader(t *testing.T) {
	srv, err := New(Options{
		Bind:          "127.0.0.1:0",
		AuthMode:      AuthModeForwardAuth,
		TrustedHeader: "Remote-User",
		APIHandler:    stubAPIHandler(`[]`),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.handler()

	// Default header is now ignored; only the configured one counts.
	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.Header.Set("Remote-Email", "alice@example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong header: expected 401, got %d", rec.Code)
	}

	req = httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.Header.Set("Remote-User", "alice")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("configured header: expected 200, got %d", rec.Code)
	}
}

func TestNew_ForwardAuthDefaultsHeaderNoPassword(t *testing.T) {
	srv, err := New(Options{
		Bind:       "127.0.0.1:0",
		AuthMode:   AuthModeForwardAuth,
		APIHandler: stubAPIHandler(""),
	})
	if err != nil {
		t.Fatalf("forward-auth without password should be valid: %v", err)
	}
	if srv.opts.TrustedHeader != DefaultTrustedHeader {
		t.Fatalf("expected default trusted header %q, got %q", DefaultTrustedHeader, srv.opts.TrustedHeader)
	}
}

func TestNew_InvalidAuthMode(t *testing.T) {
	_, err := New(Options{
		Bind:       "127.0.0.1:0",
		AuthMode:   "saml",
		APIHandler: stubAPIHandler(""),
	})
	if err == nil {
		t.Fatal("expected error for invalid auth mode")
	}
}

func TestIsLoopbackBind(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"127.0.0.1:9091", true},
		{"localhost:9091", true},
		{"[::1]:9091", true},
		{"0.0.0.0:9091", false},
		{"192.168.1.5:9091", false},
		{"127.0.0.1", true},
		{"", true},
	}
	for _, tc := range cases {
		if got := IsLoopbackBind(tc.in); got != tc.want {
			t.Errorf("IsLoopbackBind(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// TestXApiTokenRejected verifies that the retired X-Api-Token header is no
// longer accepted on the web server in either auth mode, and unauthenticated
// requests receive the normal web unauthenticated response (401 JSON for
// /api/v1/*; 302 to /login in password mode or 401 in forward-auth mode for
// HTML routes).
func TestXApiTokenRejected(t *testing.T) {
	t.Setenv("PIO_API_TOKEN", "tok")

	modes := map[string]struct {
		opts         Options
		wantHTMLCode int
		wantLocation string
	}{
		"password": {
			opts:         Options{Password: "secret"},
			wantHTMLCode: http.StatusFound,
			wantLocation: "/login",
		},
		"forward-auth": {
			opts:         Options{AuthMode: AuthModeForwardAuth},
			wantHTMLCode: http.StatusUnauthorized,
		},
	}
	for mode, tc := range modes {
		t.Run(mode, func(t *testing.T) {
			opts := tc.opts
			opts.Bind = "127.0.0.1:0"
			opts.APIHandler = stubAPIHandler(`[]`)
			srv, err := New(opts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			h := srv.handler()

			apiReq := httptest.NewRequest("GET", "/api/v1/users", nil)
			apiReq.Header.Set("X-Api-Token", "tok")
			apiRec := httptest.NewRecorder()
			h.ServeHTTP(apiRec, apiReq)
			if apiRec.Code != http.StatusUnauthorized {
				t.Fatalf("/api/v1/users with X-Api-Token: got %d, want 401", apiRec.Code)
			}
			var body map[string]string
			if err := json.Unmarshal(apiRec.Body.Bytes(), &body); err != nil || body["error"] != "unauthorized" {
				t.Fatalf("/api/v1/users body = %q, want JSON unauthorized", apiRec.Body.String())
			}

			htmlReq := httptest.NewRequest("GET", "/app", nil)
			htmlReq.Header.Set("X-Api-Token", "tok")
			htmlRec := httptest.NewRecorder()
			h.ServeHTTP(htmlRec, htmlReq)
			if htmlRec.Code != tc.wantHTMLCode {
				t.Fatalf("/app with X-Api-Token: got %d, want %d", htmlRec.Code, tc.wantHTMLCode)
			}
			if tc.wantLocation != "" && htmlRec.Header().Get("Location") != tc.wantLocation {
				t.Fatalf("/app Location = %q, want %q", htmlRec.Header().Get("Location"), tc.wantLocation)
			}
		})
	}
}

// TestForwardAuth_TrustedHosts: with TrustedHosts set, the identity header is
// honoured only for listed Hosts (port ignored, any case), so a DNS-rebound
// page that reaches the panel under its own hostname can't forge a session.
func TestForwardAuth_TrustedHosts(t *testing.T) {
	srv, err := New(Options{
		Bind:         "127.0.0.1:0",
		AuthMode:     AuthModeForwardAuth,
		TrustedHosts: []string{"pio.test4x.com"},
		APIHandler:   stubAPIHandler(`[]`),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.handler()
	cases := []struct {
		host string
		want int
	}{
		{"pio.test4x.com", http.StatusOK},
		{"PIO.test4x.com:443", http.StatusOK},
		{"evil.example:9090", http.StatusUnauthorized},
		{"10.42.0.141:9090", http.StatusUnauthorized},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/api/v1/users", nil)
		req.Host = c.host
		req.Header.Set("Remote-Email", "alice@example.com")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("Host %q: got %d, want %d", c.host, rec.Code, c.want)
		}
	}
}

// --- CSRF protection --------------------------------------------------------

func assertJSONError(t *testing.T, rec *httptest.ResponseRecorder, wantCode int) {
	t.Helper()
	if rec.Code != wantCode {
		t.Fatalf("got status %d, want %d (body=%q)", rec.Code, wantCode, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("expected application/json Content-Type, got %q", ct)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] == "" {
		t.Fatalf("expected JSON error object, got %q", rec.Body.String())
	}
}

func TestCSRF_CrossOriginAndSameSiteRejected(t *testing.T) {
	modes := []struct {
		name string
		opts func(apiHandler http.Handler) Options
		auth func(t *testing.T, h http.Handler, req *http.Request)
	}{
		{
			name: "forward-auth",
			opts: func(apiHandler http.Handler) Options {
				return Options{
					Bind:         "127.0.0.1:0",
					AuthMode:     AuthModeForwardAuth,
					TrustedHosts: []string{"pio.test4x.com"},
					APIHandler:   apiHandler,
				}
			},
			auth: func(t *testing.T, _ http.Handler, req *http.Request) {
				req.Header.Set("Remote-Email", "admin@example.com")
			},
		},
		{
			name: "password",
			opts: func(apiHandler http.Handler) Options {
				return Options{
					Bind:       "127.0.0.1:0",
					AuthMode:   AuthModePassword,
					Password:   "secret",
					APIHandler: apiHandler,
				}
			},
			auth: func() func(t *testing.T, h http.Handler, req *http.Request) {
				var c *http.Cookie
				return func(t *testing.T, h http.Handler, req *http.Request) {
					if c == nil {
						c = loginAndCookie(t, h, "secret")
					}
					req.AddCookie(c)
				}
			}(),
		},
	}

	csrfCases := []struct {
		name         string
		secFetchSite string
		origin       string
		contentType  string
	}{
		{
			name:         "cross-site text/plain",
			secFetchSite: "cross-site",
			origin:       "https://evil.example",
			contentType:  "text/plain",
		},
		{
			name:         "cross-site json",
			secFetchSite: "cross-site",
			origin:       "https://evil.example",
			contentType:  "application/json",
		},
		{
			name:         "same-site sibling subdomain",
			secFetchSite: "same-site",
			origin:       "https://other.test4x.com",
			contentType:  "application/json",
		},
		{
			name:         "legacy browser mismatched origin",
			secFetchSite: "",
			origin:       "https://evil.example",
			contentType:  "application/json",
		},
	}

	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/users", `{"username":"csrf-canary","password":"canary-value"}`},
		{http.MethodPut, "/api/v1/settings", `{}`},
		{http.MethodPatch, "/api/v1/users/alice", `{}`},
		{http.MethodDelete, "/api/v1/users/alice", ""},
		{http.MethodPost, "/web/api/logout", `{}`},
		{http.MethodPost, "/web/api/login", `{"password":"secret"}`},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			called := false
			srv, err := New(mode.opts(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			})))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			h := srv.handler()

			for _, ep := range endpoints {
				for _, tc := range csrfCases {
					t.Run(ep.method+"_"+ep.path+"_"+tc.name, func(t *testing.T) {
						called = false
						req := httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body))
						req.Host = "pio.test4x.com"
						if tc.secFetchSite != "" {
							req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
						}
						if tc.origin != "" {
							req.Header.Set("Origin", tc.origin)
						}
						if tc.contentType != "" {
							req.Header.Set("Content-Type", tc.contentType)
						}
						mode.auth(t, h, req)

						rec := httptest.NewRecorder()
						h.ServeHTTP(rec, req)
						assertJSONError(t, rec, http.StatusForbidden)
						if called {
							t.Fatal("inner API handler was invoked despite CSRF rejection")
						}
					})
				}
			}
		})
	}
}

func TestCSRF_SameOriginAndNonBrowserAllowed(t *testing.T) {
	modes := []struct {
		name string
		opts func(apiHandler http.Handler) Options
		auth func(t *testing.T, h http.Handler, req *http.Request)
	}{
		{
			name: "forward-auth",
			opts: func(apiHandler http.Handler) Options {
				return Options{
					Bind:                "127.0.0.1:0",
					AuthMode:            AuthModeForwardAuth,
					TrustedHosts:        []string{"pio.test4x.com"},
					APIHandler:          apiHandler,
					SubscriptionHandler: stubAPIHandler("sub"),
				}
			},
			auth: func(t *testing.T, _ http.Handler, req *http.Request) {
				req.Header.Set("Remote-Email", "admin@example.com")
			},
		},
		{
			name: "password",
			opts: func(apiHandler http.Handler) Options {
				return Options{
					Bind:                "127.0.0.1:0",
					AuthMode:            AuthModePassword,
					Password:            "secret",
					APIHandler:          apiHandler,
					SubscriptionHandler: stubAPIHandler("sub"),
				}
			},
			auth: func(t *testing.T, h http.Handler, req *http.Request) {
				req.AddCookie(loginAndCookie(t, h, "secret"))
			},
		},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			srv, err := New(mode.opts(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					writeJSON(w, http.StatusCreated, map[string]bool{"created": true})
					return
				}
				writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
			})))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			h := srv.handler()

			// Same-origin POST with application/json succeeds.
			req := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(`{"username":"ok"}`))
			req.Host = "pio.test4x.com"
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Origin", "https://pio.test4x.com")
			req.Header.Set("Content-Type", "application/json")
			mode.auth(t, h, req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("same-origin POST: got %d, want 201 (body=%q)", rec.Code, rec.Body.String())
			}

			// Same-origin PATCH with application/json; charset=utf-8 succeeds.
			req = httptest.NewRequest(http.MethodPatch, "/api/v1/users/ok", strings.NewReader(`{}`))
			req.Host = "pio.test4x.com"
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Origin", "https://pio.test4x.com")
			req.Header.Set("Content-Type", "application/json; charset=utf-8")
			mode.auth(t, h, req)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("same-origin PATCH with charset: got %d, want 200", rec.Code)
			}

			// Same-origin DELETE without Content-Type succeeds (matches app.js apiDELETE).
			req = httptest.NewRequest(http.MethodDelete, "/api/v1/users/ok", nil)
			req.Host = "pio.test4x.com"
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Origin", "https://pio.test4x.com")
			mode.auth(t, h, req)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("same-origin DELETE without Content-Type: got %d, want 200", rec.Code)
			}

			// Non-browser POST (no Sec-Fetch-Site / Origin) with application/json succeeds.
			req = httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(`{"username":"cli"}`))
			req.Host = "pio.test4x.com"
			req.Header.Set("Content-Type", "application/json")
			mode.auth(t, h, req)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("non-browser POST: got %d, want 201", rec.Code)
			}

			// Public GET /subscription stays accessible even with cross-site headers.
			req = httptest.NewRequest(http.MethodGet, "/subscription", nil)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			req.Header.Set("Origin", "https://evil.example")
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || rec.Body.String() != "sub" {
				t.Fatalf("GET /subscription: got %d %q, want 200 \"sub\"", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestLogin_DenyListRateLimitPerIP(t *testing.T) {
	now := time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC)
	dl := auth.New(func() time.Time { return now })
	srv, err := New(Options{
		Bind:       "127.0.0.1:0",
		Password:   "secret",
		APIHandler: stubAPIHandler(`[]`),
		DenyList:   dl,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.handler()

	postLogin := func(remoteAddr, password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"password": password})
		req := httptest.NewRequest(http.MethodPost, "/web/api/login", bytes.NewReader(body))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 10 failed attempts from the same IP (different source ports) return 401
	// and trip the per-IP deny-list.
	for i := range 10 {
		rec := postLogin("10.0.0.5:4000"+string(rune('0'+i)), "wrong")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, rec.Code)
		}
	}

	// 11th attempt from the banned IP must be rejected with 429 JSON error,
	// even if the correct password is supplied.
	rec := postLogin("10.0.0.5:49999", "secret")
	assertJSONError(t, rec, http.StatusTooManyRequests)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			t.Fatal("session cookie set for banned IP")
		}
	}

	// A different IP is unaffected and can still log in.
	other := postLogin("10.0.0.6:50000", "secret")
	if other.Code != http.StatusOK {
		t.Fatalf("different IP login: got %d, want 200 (body=%q)", other.Code, other.Body.String())
	}

	// Clearing the shared deny-list immediately unblocks the banned IP.
	dl.Clear("10.0.0.5")
	unblocked := postLogin("10.0.0.5:50001", "secret")
	if unblocked.Code != http.StatusOK {
		t.Fatalf("cleared IP login: got %d, want 200 (body=%q)", unblocked.Code, unblocked.Body.String())
	}
}

func TestLogin_OversizedBodyRejected(t *testing.T) {
	srv := newTestServer(t, "secret")
	h := srv.handler()

	oversized := `{"password":"` + strings.Repeat("a", maxLoginBodyBytes+100) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/web/api/login", strings.NewReader(oversized))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assertJSONError(t, rec, http.StatusRequestEntityTooLarge)
}

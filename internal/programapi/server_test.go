package programapi_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XGFan/joy-api/apikit"
	"github.com/guofan/pio/internal/api"
	"github.com/guofan/pio/internal/programapi"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	"github.com/guofan/pio/internal/ws"
	"go.uber.org/goleak"
)

const testClientKey = "test-secret-token"

type testEnv struct {
	srv      *programapi.Server
	disabled *programapi.Server
	db       *store.DBHandle
	reg      *registry.ConnectionRegistry
	logs     *bytes.Buffer
	upIDs    map[string]string
}

func testMasterKey() []byte {
	return bytes.Repeat([]byte{0x42}, 32)
}

func newTestEnv(t *testing.T, overrides func(*programapi.Deps)) *testEnv {
	t.Helper()
	ctx := context.Background()
	db := store.MustOpenInMemoryTest(t)
	t.Cleanup(func() { _ = db.Close() })
	mk := testMasterKey()

	if err := repo.EnsureDefaultUpstream(ctx, db.DB); err != nil {
		t.Fatal(err)
	}
	upIDs := map[string]string{"default": repo.DefaultUpstreamID}
	for i, name := range []string{"alpha", "beta", "gamma"} {
		id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
			Name:     name,
			Host:     "127.0.0.1",
			Port:     19000 + i,
			Protocol: repo.ProtocolHTTP,
			Username: "secret-upstream-user-" + name,
			Password: "secret-upstream-pass-" + name,
		})
		if err != nil {
			t.Fatal(err)
		}
		upIDs[name] = id
	}
	if err := repo.UpdateUpstreamLatency(ctx, db.DB, upIDs["alpha"], 35, time.Date(2026, 6, 1, 4, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}

	if err := repo.InsertLocalUser(ctx, db.DB, "alice", "alice-secret-pw", "note"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.ExecContext(ctx,
		`UPDATE local_users SET upstream_proxy_id = ? WHERE username = 'alice'`, upIDs["alpha"]); err != nil {
		t.Fatal(err)
	}

	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	reg := registry.New()
	hub := ws.NewHub(nil)
	t.Cleanup(func() { hub.Close() })

	keys, err := apikit.ParseClientKeys("claude-code:" + testClientKey)
	if err != nil {
		t.Fatal(err)
	}
	logs := new(bytes.Buffer)
	env := &testEnv{
		db:    db,
		reg:   reg,
		logs:  logs,
		upIDs: upIDs,
	}

	deps := programapi.Deps{
		DB:       db.DB,
		Core:     core,
		Registry: reg,
		Hub:      hub,
		ProxyStatus: func() (bool, string) {
			return true, "0.0.0.0:8080"
		},
		TestAllLatency: func(ctx context.Context) ([]api.LatencyResult, error) {
			return []api.LatencyResult{
				{UpstreamID: upIDs["alpha"], OK: true, LatencyMS: 35},
				{UpstreamID: upIDs["beta"], OK: false, LatencyMS: 0},
			}, nil
		},
		TestUpstreamLatency: func(ctx context.Context, upstreamID string) (*api.LatencyResult, error) {
			if upstreamID == "missing" {
				return nil, repo.ErrNotFound
			}
			return &api.LatencyResult{UpstreamID: upstreamID, OK: true, LatencyMS: 28}, nil
		},
		Keys:      keys,
		PublicURL: "https://pio.example.com",
		Logger:    slog.New(slog.NewTextHandler(logs, nil)),
	}
	if overrides != nil {
		overrides(&deps)
	}

	env.srv = programapi.New(deps)
	t.Cleanup(func() { env.srv.Close() })

	disabledDeps := deps
	disabledDeps.Keys = apikit.Keys{}
	disabledDeps.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	env.disabled = programapi.New(disabledDeps)
	t.Cleanup(func() { env.disabled.Close() })

	return env
}

func doReq(h http.Handler, method, target, body, auth string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func decodeErr(t *testing.T, rr *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body is not JSON (%d): %s", rr.Code, rr.Body.String())
	}
	if body.Error == "" || body.Message == "" {
		t.Fatalf("error body missing error/message (%d): %s", rr.Code, rr.Body.String())
	}
	return body.Error, body.Message
}

func TestAuthMatrixAllEndpoints(t *testing.T) {
	e := newTestEnv(t, nil)
	auth := "Bearer " + testClientKey

	// Seed one latency test job so GET /v1/latency-tests/{id} has a happy path too.
	seedResp := doReq(e.srv.Handler(), http.MethodPost, "/v1/latency-tests", "", auth)
	if seedResp.Code != http.StatusAccepted {
		t.Fatalf("seed latency test = %d %s", seedResp.Code, seedResp.Body.String())
	}
	var accepted apikit.AcceptedBody
	if err := json.Unmarshal(seedResp.Body.Bytes(), &accepted); err != nil {
		t.Fatal(err)
	}

	endpoints := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{"getProxyStatus", http.MethodGet, "/v1/proxy/status", "", http.StatusOK},
		{"listUpstreams", http.MethodGet, "/v1/upstreams", "", http.StatusOK},
		{"listConnections", http.MethodGet, "/v1/connections", "", http.StatusOK},
		{"createLatencyTest", http.MethodPost, "/v1/latency-tests", "", http.StatusAccepted},
		{"getLatencyTest", http.MethodGet, accepted.PollURL, "", http.StatusOK},
		{"testUpstreamLatency", http.MethodPost, "/v1/upstreams/" + e.upIDs["alpha"] + "/latency-tests", "", http.StatusOK},
		{"listUserRules", http.MethodGet, "/v1/users/alice/rules", "", http.StatusOK},
		{"replaceUserRules", http.MethodPut, "/v1/users/alice/rules", `{"rules":[{"domain":"example.com","upstream_proxy_id":"` + e.upIDs["beta"] + `"}]}`, http.StatusOK},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			// Missing key -> 401
			rr := doReq(e.srv.Handler(), ep.method, ep.path, ep.body, "")
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("no key: status = %d, want 401: %s", rr.Code, rr.Body.String())
			}
			if rr.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("missing WWW-Authenticate: Bearer header")
			}
			if code, _ := decodeErr(t, rr); code != "unauthorized" {
				t.Errorf("no key error = %q, want unauthorized", code)
			}

			// Invalid key -> 401
			rr = doReq(e.srv.Handler(), ep.method, ep.path, ep.body, "Bearer wrong-key")
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("bad key: status = %d, want 401: %s", rr.Code, rr.Body.String())
			}
			if code, _ := decodeErr(t, rr); code != "unauthorized" {
				t.Errorf("bad key error = %q, want unauthorized", code)
			}

			// Unconfigured keys -> 404
			rr = doReq(e.disabled.Handler(), ep.method, ep.path, ep.body, auth)
			if rr.Code != http.StatusNotFound {
				t.Fatalf("unconfigured keys: status = %d, want 404: %s", rr.Code, rr.Body.String())
			}
			if code, _ := decodeErr(t, rr); code != "not_found" {
				t.Errorf("unconfigured keys error = %q, want not_found", code)
			}

			// Valid key -> happy path
			rr = doReq(e.srv.Handler(), ep.method, ep.path, ep.body, auth)
			if rr.Code != ep.wantStatus {
				t.Fatalf("happy path: status = %d, want %d: %s", rr.Code, ep.wantStatus, rr.Body.String())
			}
		})
	}

	if !strings.Contains(e.logs.String(), "caller=claude-code") {
		t.Errorf("expected caller name in logs, got: %s", e.logs.String())
	}
}

func TestOpenAPIAndPathIsolation(t *testing.T) {
	e := newTestEnv(t, nil)

	// /openapi.json must be accessible without auth, even when no keys are configured.
	for name, h := range map[string]http.Handler{"enabled": e.srv.Handler(), "disabled": e.disabled.Handler()} {
		rr := doReq(h, http.MethodGet, "/openapi.json", "", "")
		if rr.Code != http.StatusOK {
			t.Fatalf("%s /openapi.json = %d: %s", name, rr.Code, rr.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
			t.Fatalf("%s invalid openapi json: %v", name, err)
		}
		if doc["x-conventions"] != "joy-v1" {
			t.Errorf("%s x-conventions = %v", name, doc["x-conventions"])
		}
		paths, ok := doc["paths"].(map[string]any)
		if !ok {
			t.Fatalf("%s missing paths object", name)
		}
		wantRoutes := map[string][]string{
			"/v1/proxy/status":                 {"get"},
			"/v1/upstreams":                    {"get"},
			"/v1/connections":                  {"get"},
			"/v1/latency-tests":                {"post"},
			"/v1/latency-tests/{id}":           {"get"},
			"/v1/upstreams/{id}/latency-tests": {"post"},
			"/v1/users/{username}/rules":       {"get", "put"},
		}
		if len(paths) != len(wantRoutes) {
			t.Fatalf("%s path count = %d, want %d: %v", name, len(paths), len(wantRoutes), paths)
		}
		for p, methods := range wantRoutes {
			item, ok := paths[p].(map[string]any)
			if !ok {
				t.Errorf("%s missing path %s in OpenAPI", name, p)
				continue
			}
			for _, m := range methods {
				if _, ok := item[m]; !ok {
					t.Errorf("%s missing %s %s in OpenAPI", name, strings.ToUpper(m), p)
				}
			}
		}
	}

	// Non-/v1 and path-traversal attempts over real TCP (so %2e%2e and .. are sent verbatim).
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()
	addr := ts.Listener.Addr().String()

	badPaths := []string{
		"/",
		"/api/v1/users",
		"/api/v1/keys",
		"/api/v1/settings",
		"/subscription",
		"/docs",
		"/openapi.yaml",
		"/openapi-3.0.json",
		"/v1/../api/v1/users",
		"/v1/%2e%2e/api/v1/users",
		"/v1/%2E%2E/api/v1/users",
		"/v1/../openapi.json",
		"/v1/keys",
		"/v1/users",
		"/v1/settings",
		"/v1/shutdown",
	}
	for _, rawPath := range badPaths {
		t.Run("404_"+rawPath, func(t *testing.T) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, err = conn.Write([]byte("GET " + rawPath + " HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + testClientKey + "\r\nConnection: close\r\n\r\n"))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: status = %d, want 404, body = %s", rawPath, resp.StatusCode, string(body))
			}
			var errBody struct {
				Error   string `json:"error"`
				Message string `json:"message"`
			}
			if err := json.Unmarshal(body, &errBody); err != nil || errBody.Error != "not_found" || errBody.Message == "" {
				t.Fatalf("%s: expected JSON not_found error, got %q", rawPath, string(body))
			}
		})
	}
}

func TestProxyStatus(t *testing.T) {
	e := newTestEnv(t, nil)
	rr := doReq(e.srv.Handler(), http.MethodGet, "/v1/proxy/status", "", "Bearer "+testClientKey)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d %s", rr.Code, rr.Body.String())
	}
	var out programapi.ProxyStatus
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Running || out.ProxyAddr != "0.0.0.0:8080" {
		t.Fatalf("unexpected status: %+v", out)
	}
}

func TestListUpstreamsPaginationAndNoSecrets(t *testing.T) {
	e := newTestEnv(t, nil)
	auth := "Bearer " + testClientKey

	var all []programapi.Upstream
	cursor := ""
	for pageNum := 0; pageNum < 5; pageNum++ {
		target := "/v1/upstreams?limit=2"
		if cursor != "" {
			target += "&cursor=" + cursor
		}
		rr := doReq(e.srv.Handler(), http.MethodGet, target, "", auth)
		if rr.Code != http.StatusOK {
			t.Fatalf("page %d status = %d %s", pageNum, rr.Code, rr.Body.String())
		}
		raw := rr.Body.String()
		for _, forbidden := range []string{"secret-upstream-user", "secret-upstream-pass", `"username"`, `"password"`, `"source_api_key_id"`} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("response leaked forbidden field/value %q: %s", forbidden, raw)
			}
		}
		var page apikit.Page[programapi.Upstream]
		if err := json.Unmarshal(rr.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		all = append(all, page.Items...)
		if !page.HasMore {
			if page.NextCursor != nil {
				t.Fatalf("expected nil next_cursor on last page")
			}
			break
		}
		if page.NextCursor == nil || *page.NextCursor == "" {
			t.Fatalf("expected non-empty next_cursor when has_more=true")
		}
		cursor = *page.NextCursor
	}
	// 1 default + 3 manual = 4 upstreams total.
	if len(all) != 4 {
		t.Fatalf("collected %d upstreams, want 4", len(all))
	}
	for _, u := range all {
		if u.LastSeenAt.Location() != time.UTC {
			t.Errorf("upstream %s last_seen_at not UTC: %v", u.ID, u.LastSeenAt)
		}
		if u.LastLatencyAt != nil && u.LastLatencyAt.Location() != time.UTC {
			t.Errorf("upstream %s last_latency_at not UTC: %v", u.ID, u.LastLatencyAt)
		}
	}

	// Error paths: invalid cursor and limit > 100.
	rr := doReq(e.srv.Handler(), http.MethodGet, "/v1/upstreams?cursor=not-valid-base64!!!", "", auth)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad cursor status = %d, want 422: %s", rr.Code, rr.Body.String())
	}
	if code, _ := decodeErr(t, rr); code != "invalid_request" {
		t.Errorf("bad cursor code = %q", code)
	}

	rr = doReq(e.srv.Handler(), http.MethodGet, "/v1/upstreams?limit=101", "", auth)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("limit=101 status = %d, want 422: %s", rr.Code, rr.Body.String())
	}
	if code, _ := decodeErr(t, rr); code != "invalid_request" {
		t.Errorf("limit=101 code = %q", code)
	}

	// Tie-breaking on identical (source, country_code, display_name) across page boundaries.
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := e.db.DB.ExecContext(ctx,
		`INSERT INTO api_keys (id, label, encrypted_key, added_at) VALUES (1, 'k1', ?, ?)`,
		[]byte("enc-key"), now,
	); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ws-3", "ws-1", "ws-2"} {
		if _, err := e.db.DB.ExecContext(ctx, `
			INSERT INTO upstream_proxies
				(id, source, source_api_key_id, manual_name, host, port, username,
				 encrypted_password, protocol, display_name, country_code, city_name, last_seen_at)
			VALUES (?, 'webshare', 1, '', '10.0.0.1', 8080, 'secret-upstream-user', ?, 'http', 'US-Dup', 'US', 'NYC', ?)`,
			id, []byte("secret-upstream-pass"), now,
		); err != nil {
			t.Fatal(err)
		}
	}
	var tiedIDs []string
	cursor = ""
	for pageNum := 0; pageNum < 10; pageNum++ {
		target := "/v1/upstreams?limit=2"
		if cursor != "" {
			target += "&cursor=" + cursor
		}
		rr := doReq(e.srv.Handler(), http.MethodGet, target, "", auth)
		if rr.Code != http.StatusOK {
			t.Fatalf("tied page %d status = %d %s", pageNum, rr.Code, rr.Body.String())
		}
		var page apikit.Page[programapi.Upstream]
		if err := json.Unmarshal(rr.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		for _, u := range page.Items {
			if u.Source == repo.SourceWebshare {
				tiedIDs = append(tiedIDs, u.ID)
			}
		}
		if !page.HasMore {
			break
		}
		cursor = *page.NextCursor
	}
	wantTied := []string{"ws-1", "ws-2", "ws-3"}
	if strings.Join(tiedIDs, ",") != strings.Join(wantTied, ",") {
		t.Fatalf("tied webshare order = %v, want %v", tiedIDs, wantTied)
	}

	// Cursor past the last row returns an empty items array with has_more=false.
	pastCursor := apikit.EncodeCursor(struct {
		Source      string `json:"source"`
		CountryCode string `json:"country_code"`
		DisplayName string `json:"display_name"`
		ID          string `json:"id"`
	}{Source: "webshare", CountryCode: "US", DisplayName: "US-Dup", ID: "ws-3"})
	rr = doReq(e.srv.Handler(), http.MethodGet, "/v1/upstreams?limit=2&cursor="+pastCursor, "", auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("past-end cursor status = %d %s", rr.Code, rr.Body.String())
	}
	var emptyPage apikit.Page[programapi.Upstream]
	if err := json.Unmarshal(rr.Body.Bytes(), &emptyPage); err != nil {
		t.Fatal(err)
	}
	if emptyPage.Items == nil || len(emptyPage.Items) != 0 || emptyPage.HasMore || emptyPage.NextCursor != nil {
		t.Fatalf("expected empty page past end, got %+v", emptyPage)
	}
}

func TestListConnectionsPagination(t *testing.T) {
	e := newTestEnv(t, nil)
	auth := "Bearer " + testClientKey

	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.FixedZone("UTC+8", 8*3600))
	for i := 0; i < 3; i++ {
		c := &registry.ActiveConnection{
			Username:   "alice",
			UpstreamID: e.upIDs["alpha"],
			ClientAddr: "127.0.0.1:50000",
			Protocol:   "http",
			Target:     "example.com:443",
			AcceptedAt: t0.Add(time.Duration(i) * time.Second),
			CancelFunc: func() {},
		}
		c.BytesIn.Store(int64(100 + i))
		c.BytesOut.Store(int64(200 + i))
		e.reg.Register(c)
	}

	rr1 := doReq(e.srv.Handler(), http.MethodGet, "/v1/connections?limit=2", "", auth)
	if rr1.Code != http.StatusOK {
		t.Fatalf("page 1 = %d %s", rr1.Code, rr1.Body.String())
	}
	if !strings.Contains(rr1.Body.String(), `"accepted_at":"2026-06-01T02:00:00Z"`) {
		t.Fatalf("expected RFC3339 UTC accepted_at in response: %s", rr1.Body.String())
	}
	var p1 apikit.Page[programapi.Connection]
	if err := json.Unmarshal(rr1.Body.Bytes(), &p1); err != nil {
		t.Fatal(err)
	}
	if len(p1.Items) != 2 || !p1.HasMore || p1.NextCursor == nil {
		t.Fatalf("unexpected page 1: %+v", p1)
	}

	rr2 := doReq(e.srv.Handler(), http.MethodGet, "/v1/connections?limit=2&cursor="+*p1.NextCursor, "", auth)
	if rr2.Code != http.StatusOK {
		t.Fatalf("page 2 = %d %s", rr2.Code, rr2.Body.String())
	}
	var p2 apikit.Page[programapi.Connection]
	if err := json.Unmarshal(rr2.Body.Bytes(), &p2); err != nil {
		t.Fatal(err)
	}
	if len(p2.Items) != 1 || p2.HasMore || p2.NextCursor != nil || p2.Items[0].ID <= p1.Items[1].ID {
		t.Fatalf("unexpected page 2: %+v", p2)
	}

	// Error path: invalid cursor.
	rrBad := doReq(e.srv.Handler(), http.MethodGet, "/v1/connections?cursor=!!!", "", auth)
	if rrBad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad cursor = %d, want 422", rrBad.Code)
	}
	if code, _ := decodeErr(t, rrBad); code != "invalid_request" {
		t.Errorf("bad cursor code = %q", code)
	}
}

func TestBatchLatencyTestAsyncLifecycle(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	e := newTestEnv(t, func(d *programapi.Deps) {
		d.TestAllLatency = func(ctx context.Context) ([]api.LatencyResult, error) {
			close(started)
			select {
			case <-release:
				return []api.LatencyResult{{UpstreamID: "u1", OK: true, LatencyMS: 42}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	})
	auth := "Bearer " + testClientKey

	rr := doReq(e.srv.Handler(), http.MethodPost, "/v1/latency-tests", "", auth)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("POST = %d %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Errorf("missing Retry-After header")
	}
	var acc apikit.AcceptedBody
	if err := json.Unmarshal(rr.Body.Bytes(), &acc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(acc.ID, "lt_") || acc.Status != apikit.JobQueued || acc.PollURL != "/v1/latency-tests/"+acc.ID {
		t.Fatalf("unexpected accepted body: %+v", acc)
	}

	<-started
	rrRunning := doReq(e.srv.Handler(), http.MethodGet, acc.PollURL, "", auth)
	if rrRunning.Code != http.StatusOK {
		t.Fatalf("GET running = %d %s", rrRunning.Code, rrRunning.Body.String())
	}
	var runningJob programapi.LatencyTest
	if err := json.Unmarshal(rrRunning.Body.Bytes(), &runningJob); err != nil {
		t.Fatal(err)
	}
	if runningJob.Status != apikit.JobRunning || runningJob.StartedAt == nil {
		t.Fatalf("expected running job with started_at, got %+v", runningJob)
	}

	close(release)
	var doneJob programapi.LatencyTest
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rrDone := doReq(e.srv.Handler(), http.MethodGet, acc.PollURL, "", auth)
		if rrDone.Code != http.StatusOK {
			t.Fatalf("GET done = %d %s", rrDone.Code, rrDone.Body.String())
		}
		if err := json.Unmarshal(rrDone.Body.Bytes(), &doneJob); err != nil {
			t.Fatal(err)
		}
		if doneJob.Status == apikit.JobSucceeded {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if doneJob.Status != apikit.JobSucceeded || doneJob.CompletedAt == nil || len(doneJob.Results) != 1 || doneJob.Results[0].LatencyMS != 42 {
		t.Fatalf("expected succeeded job with result, got %+v", doneJob)
	}

	// Unknown job -> 404
	rr404 := doReq(e.srv.Handler(), http.MethodGet, "/v1/latency-tests/lt_nonexistent", "", auth)
	if rr404.Code != http.StatusNotFound {
		t.Fatalf("unknown job = %d, want 404", rr404.Code)
	}
	if code, _ := decodeErr(t, rr404); code != "not_found" {
		t.Errorf("unknown job code = %q", code)
	}
}

func TestBatchLatencyTestFailureAndNotConfigured(t *testing.T) {
	e := newTestEnv(t, func(d *programapi.Deps) {
		d.TestAllLatency = func(ctx context.Context) ([]api.LatencyResult, error) {
			return nil, errors.New("db boom")
		}
	})
	auth := "Bearer " + testClientKey

	rr := doReq(e.srv.Handler(), http.MethodPost, "/v1/latency-tests", "", auth)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("POST = %d %s", rr.Code, rr.Body.String())
	}
	var acc apikit.AcceptedBody
	_ = json.Unmarshal(rr.Body.Bytes(), &acc)

	var failedJob programapi.LatencyTest
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rrPoll := doReq(e.srv.Handler(), http.MethodGet, acc.PollURL, "", auth)
		_ = json.Unmarshal(rrPoll.Body.Bytes(), &failedJob)
		if failedJob.Status == apikit.JobFailed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if failedJob.Status != apikit.JobFailed || failedJob.Error == nil || failedJob.Error.Code != "internal" || failedJob.Error.Message == "" {
		t.Fatalf("expected failed job with error, got %+v", failedJob)
	}

	// Not configured -> 500
	eNil := newTestEnv(t, func(d *programapi.Deps) {
		d.TestAllLatency = nil
	})
	rr500 := doReq(eNil.srv.Handler(), http.MethodPost, "/v1/latency-tests", "", auth)
	if rr500.Code != http.StatusInternalServerError {
		t.Fatalf("unconfigured POST = %d, want 500", rr500.Code)
	}
	if code, _ := decodeErr(t, rr500); code != "internal" {
		t.Errorf("unconfigured POST code = %q", code)
	}
}

func TestSingleUpstreamLatency(t *testing.T) {
	e := newTestEnv(t, nil)
	auth := "Bearer " + testClientKey

	rr := doReq(e.srv.Handler(), http.MethodPost, "/v1/upstreams/"+e.upIDs["alpha"]+"/latency-tests", "", auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d %s", rr.Code, rr.Body.String())
	}
	var out programapi.LatencyResult
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.UpstreamID != e.upIDs["alpha"] || !out.OK || out.LatencyMS != 28 {
		t.Fatalf("unexpected result: %+v", out)
	}

	// Error path: unknown upstream -> 404.
	rr404 := doReq(e.srv.Handler(), http.MethodPost, "/v1/upstreams/missing/latency-tests", "", auth)
	if rr404.Code != http.StatusNotFound {
		t.Fatalf("unknown upstream = %d, want 404: %s", rr404.Code, rr404.Body.String())
	}
	if code, _ := decodeErr(t, rr404); code != "not_found" {
		t.Errorf("unknown upstream code = %q", code)
	}
}

func TestUserRulesGetAndReplace(t *testing.T) {
	e := newTestEnv(t, nil)
	auth := "Bearer " + testClientKey
	alpha, beta := e.upIDs["alpha"], e.upIDs["beta"]

	// Initially empty page.
	rr := doReq(e.srv.Handler(), http.MethodGet, "/v1/users/alice/rules", "", auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("initial GET = %d %s", rr.Code, rr.Body.String())
	}
	var initial apikit.Page[programapi.UserRule]
	if err := json.Unmarshal(rr.Body.Bytes(), &initial); err != nil {
		t.Fatal(err)
	}
	if initial.Items == nil || len(initial.Items) != 0 || initial.HasMore || initial.NextCursor != nil {
		t.Fatalf("unexpected initial rules page: %+v", initial)
	}

	// Register connections to verify selective teardown on PUT.
	regConn := func(proto, target, up, rule string) *atomic.Bool {
		cancelled := &atomic.Bool{}
		e.reg.Register(&registry.ActiveConnection{
			Username:   "alice",
			UpstreamID: up,
			Protocol:   proto,
			Target:     target,
			Rule:       rule,
			AcceptedAt: time.Now().UTC(),
			CancelFunc: func() { cancelled.Store(true) },
		})
		return cancelled
	}
	rerouted := regConn("http", "sub.example.com:443", alpha, "")
	unaffected := regConn("http", "other.org:443", alpha, "")
	udp := regConn("socks5-udp", "sub.example.com:443", alpha, "")

	// Replace with normalized domain.
	rr = doReq(e.srv.Handler(), http.MethodPut, "/v1/users/alice/rules",
		`{"rules":[{"domain":"*.Example.COM.","upstream_proxy_id":"`+beta+`"}]}`, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rr.Code, rr.Body.String())
	}
	var putOut programapi.ReplaceUserRulesResult
	if err := json.Unmarshal(rr.Body.Bytes(), &putOut); err != nil {
		t.Fatal(err)
	}
	if len(putOut.Rules) != 1 || putOut.Rules[0].Domain != "example.com" ||
		putOut.Rules[0].UpstreamProxyID == nil || *putOut.Rules[0].UpstreamProxyID != beta ||
		putOut.ClosedConnections != 1 {
		t.Fatalf("unexpected PUT result: %+v", putOut)
	}
	if !rerouted.Load() || unaffected.Load() || udp.Load() {
		t.Fatalf("connection teardown mismatch: rerouted=%v unaffected=%v udp=%v", rerouted.Load(), unaffected.Load(), udp.Load())
	}

	// GET reflects updated rules and isolates other users' rules.
	if err := repo.InsertLocalUser(context.Background(), e.db.DB, "bob", "bob-pw", ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertLocalUser(context.Background(), e.db.DB, "charlie", "charlie-pw", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.DB.ExecContext(context.Background(),
		`INSERT INTO user_rules (username, domain, upstream_proxy_id) VALUES ('bob', 'bob-only.org', ?)`, alpha); err != nil {
		t.Fatal(err)
	}
	rr = doReq(e.srv.Handler(), http.MethodGet, "/v1/users/alice/rules", "", auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rr.Code, rr.Body.String())
	}
	var after apikit.Page[programapi.UserRule]
	_ = json.Unmarshal(rr.Body.Bytes(), &after)
	if len(after.Items) != 1 || after.Items[0].Domain != "example.com" {
		t.Fatalf("unexpected GET after PUT: %+v", after)
	}
	rr = doReq(e.srv.Handler(), http.MethodGet, "/v1/users/charlie/rules", "", auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET charlie = %d %s", rr.Code, rr.Body.String())
	}
	var charliePage apikit.Page[programapi.UserRule]
	if err := json.Unmarshal(rr.Body.Bytes(), &charliePage); err != nil {
		t.Fatal(err)
	}
	if charliePage.Items == nil || len(charliePage.Items) != 0 {
		t.Fatalf("expected empty items array for charlie, got %+v", charliePage)
	}

	// Clear rules with empty array.
	rr = doReq(e.srv.Handler(), http.MethodPut, "/v1/users/alice/rules", `{"rules":[]}`, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT empty = %d %s", rr.Code, rr.Body.String())
	}

	// Error cases.
	errCases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
		wantCode   string
	}{
		{"get unknown user", http.MethodGet, "/v1/users/nobody/rules", "", http.StatusNotFound, "not_found"},
		{"put unknown user", http.MethodPut, "/v1/users/nobody/rules", `{"rules":[{"domain":"a.com","upstream_proxy_id":"` + beta + `"}]}`, http.StatusNotFound, "not_found"},
		{"bad json", http.MethodPut, "/v1/users/alice/rules", `{`, http.StatusBadRequest, "invalid_request"},
		{"invalid domain", http.MethodPut, "/v1/users/alice/rules", `{"rules":[{"domain":"bad domain!","upstream_proxy_id":"` + beta + `"}]}`, http.StatusUnprocessableEntity, "invalid_request"},
		{"duplicate domain", http.MethodPut, "/v1/users/alice/rules", `{"rules":[{"domain":"+.a.com","upstream_proxy_id":"` + beta + `"},{"domain":"a.com","upstream_proxy_id":"` + beta + `"}]}`, http.StatusUnprocessableEntity, "invalid_request"},
		{"unknown upstream", http.MethodPut, "/v1/users/alice/rules", `{"rules":[{"domain":"a.com","upstream_proxy_id":"nope"}]}`, http.StatusUnprocessableEntity, "invalid_request"},
		{"empty upstream", http.MethodPut, "/v1/users/alice/rules", `{"rules":[{"domain":"a.com","upstream_proxy_id":""}]}`, http.StatusUnprocessableEntity, "invalid_request"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			rr := doReq(e.srv.Handler(), tc.method, tc.path, tc.body, auth)
			if rr.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rr.Code, tc.wantStatus, rr.Body.String())
			}
			if code, _ := decodeErr(t, rr); code != tc.wantCode {
				t.Errorf("code = %q, want %q: %s", code, tc.wantCode, rr.Body.String())
			}
		})
	}
}

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

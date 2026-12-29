package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/guofan/pio/internal/api"
	"github.com/guofan/pio/internal/auth"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	"github.com/guofan/pio/internal/ws"
)

// TestAPI_UserAndUniversalPasswordSwapsAvoidUpstreamScan verifies that addUser,
// patchUser (password), deleteUser, and putUniversalPassword perform zero
// queries/decrypts against upstream_proxies and keep unaffected users'
// CancelGroup pointers unchanged.
func TestAPI_UserAndUniversalPasswordSwapsAvoidUpstreamScan(t *testing.T) {
	ctx := context.Background()
	db := store.MustOpenInMemoryTest(t)
	t.Cleanup(func() { _ = db.Close() })
	mk := subKey()

	upID, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "P1", Host: "127.0.0.1", Port: 9001, Protocol: repo.ProtocolHTTP,
		Username: "u", Password: "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertLocalUser(ctx, db.DB, "alice", "apw", ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateLocalUserMapping(ctx, db.DB, "alice", &upID); err != nil {
		t.Fatal(err)
	}

	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	aliceCG := core.Snapshot().Users["alice"].CancelGroup

	// Corrupt P1's encrypted_password in SQLite so any full-table scan (Hydrate)
	// would fail decryption and leave the snapshot stale or return 500.
	if _, err := db.DB.ExecContext(ctx, `UPDATE upstream_proxies SET encrypted_password = X'deadbeef' WHERE id = ?`, upID); err != nil {
		t.Fatal(err)
	}

	reg := registry.New()
	hub := ws.NewHub(nil)
	t.Cleanup(hub.Close)
	h := api.New(api.Deps{
		DB: db.DB, MasterKey: mk, Core: core, Registry: reg, Hub: hub, DenyList: auth.New(nil),
	}).Handler()

	do := func(method, path, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rr
	}

	// POST /api/v1/users
	if rr := do("POST", "/api/v1/users", `{"username":"bob","password":"bpw"}`); rr.Code != 201 {
		t.Fatalf("POST /users = %d %s", rr.Code, rr.Body.String())
	}
	if got := core.Snapshot().Users["bob"]; got == nil || got.PasswordPlain != "bpw" || !got.Broken {
		t.Fatalf("bob not added to snapshot: %+v", got)
	}
	if core.Snapshot().Users["alice"].CancelGroup != aliceCG {
		t.Fatal("alice CancelGroup changed after addUser")
	}

	// PATCH /api/v1/users/bob (password)
	bobCG := core.Snapshot().Users["bob"].CancelGroup
	if rr := do("PATCH", "/api/v1/users/bob", `{"password":"bpw2"}`); rr.Code != 200 {
		t.Fatalf("PATCH /users/bob = %d %s", rr.Code, rr.Body.String())
	}
	if got := core.Snapshot().Users["bob"]; got.PasswordPlain != "bpw2" || got.CancelGroup != bobCG {
		t.Fatalf("bob password swap failed: %+v", got)
	}
	if core.Snapshot().Users["alice"].CancelGroup != aliceCG {
		t.Fatal("alice CancelGroup changed after patchUser")
	}

	// PUT /api/v1/settings/universal-password
	if rr := do("PUT", "/api/v1/settings/universal-password", `{"password":"univ123"}`); rr.Code != 200 {
		t.Fatalf("PUT universal-password = %d %s", rr.Code, rr.Body.String())
	}
	if core.Snapshot().UniversalPwd != "univ123" {
		t.Fatalf("UniversalPwd = %q, want univ123", core.Snapshot().UniversalPwd)
	}
	if core.Snapshot().Users["alice"].CancelGroup != aliceCG {
		t.Fatal("alice CancelGroup changed after putUniversalPassword")
	}

	// DELETE /api/v1/users/bob
	if rr := do("DELETE", "/api/v1/users/bob", ""); rr.Code != 200 {
		t.Fatalf("DELETE /users/bob = %d %s", rr.Code, rr.Body.String())
	}
	if _, exists := core.Snapshot().Users["bob"]; exists {
		t.Fatal("bob still in snapshot after deleteUser")
	}
	select {
	case <-bobCG.Context().Done():
	default:
		t.Fatal("bob CancelGroup not cancelled after deleteUser")
	}
	if core.Snapshot().Users["alice"].CancelGroup != aliceCG {
		t.Fatal("alice CancelGroup changed after deleteUser")
	}
}

// TestAPI_ManualProxyIncrementalSwaps verifies addManualProxy, patchManualProxy,
// and deleteManualProxy query at most the single target row from upstream_proxies,
// update ByDisplayName & rules, and tear down active connections.
func TestAPI_ManualProxyIncrementalSwaps(t *testing.T) {
	ctx := context.Background()
	db := store.MustOpenInMemoryTest(t)
	t.Cleanup(func() { _ = db.Close() })
	mk := subKey()

	otherID, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "Other", Host: "127.0.0.1", Port: 9001, Protocol: repo.ProtocolHTTP,
		Username: "ou", Password: "opw",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertLocalUser(ctx, db.DB, "alice", "apw", ""); err != nil {
		t.Fatal(err)
	}
	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	otherRoute0 := core.Snapshot().ByDisplayName["Other"]

	// Corrupt otherID's ciphertext so any full-table scan fails decryption.
	if _, err := db.DB.ExecContext(ctx, `UPDATE upstream_proxies SET encrypted_password = X'deadbeef' WHERE id = ?`, otherID); err != nil {
		t.Fatal(err)
	}

	reg := registry.New()
	hub := ws.NewHub(nil)
	t.Cleanup(hub.Close)
	h := api.New(api.Deps{
		DB: db.DB, MasterKey: mk, Core: core, Registry: reg, Hub: hub, DenyList: auth.New(nil),
	}).Handler()

	do := func(method, path, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rr
	}

	// 1. POST /api/v1/manual-proxies
	rr := do("POST", "/api/v1/manual-proxies",
		`{"name":"M1","host":"10.1.1.1","port":3128,"protocol":"http","username":"u1","password":"p1"}`)
	if rr.Code != 201 {
		t.Fatalf("POST manual-proxies = %d %s", rr.Code, rr.Body.String())
	}
	var added struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	if core.Snapshot().ByDisplayName["M1"] == nil || core.Snapshot().ByDisplayName["Other"] != otherRoute0 {
		t.Fatalf("ByDisplayName after add: %+v", core.Snapshot().ByDisplayName)
	}

	// Register a universal-routed connection to added.ID and verify PATCH tears it down.
	closedByEdit := &atomic.Bool{}
	reg.Register(&registry.ActiveConnection{
		Username: "M1", UpstreamID: added.ID, Protocol: "http", Target: "example.com:443",
		CancelFunc: func() { closedByEdit.Store(true) },
	})

	// 2. PATCH /api/v1/manual-proxies/{id}
	rr = do("PATCH", "/api/v1/manual-proxies/"+added.ID,
		`{"name":"M1-Renamed","host":"10.1.1.2","port":3129,"protocol":"http","username":"u2","password":"p2"}`)
	if rr.Code != 200 {
		t.Fatalf("PATCH manual-proxies = %d %s", rr.Code, rr.Body.String())
	}
	if !closedByEdit.Load() {
		t.Fatal("active connection to edited manual proxy was not closed")
	}
	if core.Snapshot().ByDisplayName["M1"] != nil {
		t.Fatal("old display name M1 still present")
	}
	if r := core.Snapshot().ByDisplayName["M1-Renamed"]; r == nil || r.Upstream.Host != "10.1.1.2" || r.UpstreamPwd != "p2" {
		t.Fatalf("renamed display-name route wrong: %+v", r)
	}

	// Register another connection and verify DELETE tears it down and removes the upstream.
	closedByDelete := &atomic.Bool{}
	reg.Register(&registry.ActiveConnection{
		Username: "M1-Renamed", UpstreamID: added.ID, Protocol: "http", Target: "example.com:443",
		CancelFunc: func() { closedByDelete.Store(true) },
	})

	// 3. DELETE /api/v1/manual-proxies/{id}
	rr = do("DELETE", "/api/v1/manual-proxies/"+added.ID, "")
	if rr.Code != 200 {
		t.Fatalf("DELETE manual-proxies = %d %s", rr.Code, rr.Body.String())
	}
	if !closedByDelete.Load() {
		t.Fatal("active connection to deleted manual proxy was not closed")
	}
	if core.Snapshot().Upstreams[added.ID] != nil || core.Snapshot().ByDisplayName["M1-Renamed"] != nil {
		t.Fatal("deleted manual proxy still present in snapshot")
	}
	if core.Snapshot().ByDisplayName["Other"] != otherRoute0 {
		t.Fatal("unaffected Other route should be preserved")
	}
}

// TestAPI_SyncKeyRebuildsExactlyOnce verifies that POST /api/v1/keys/{id}/sync
// performs exactly one RebuildAfterSync (one snapshot Version increment) when
// wired with a SyncKey callback that only syncs SQLite (as in cli/run.go).
func TestAPI_SyncKeyRebuildsExactlyOnce(t *testing.T) {
	ctx := context.Background()
	db := store.MustOpenInMemoryTest(t)
	t.Cleanup(func() { _ = db.Close() })
	mk := subKey()

	keyID, err := repo.InsertApiKey(ctx, db.DB, mk, "Primary", "sk_test")
	if err != nil {
		t.Fatal(err)
	}
	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	vBefore := core.Snapshot().Version

	var syncCalls atomic.Int32
	hub := ws.NewHub(nil)
	t.Cleanup(hub.Close)
	h := api.New(api.Deps{
		DB:        db.DB,
		MasterKey: mk,
		Core:      core,
		Registry:  registry.New(),
		Hub:       hub,
		DenyList:  auth.New(nil),
		SyncKey: func(ctx context.Context, id int64) error {
			syncCalls.Add(1)
			return nil
		},
	}).Handler()

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/keys/1/sync", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /keys/%d/sync = %d %s", keyID, rr.Code, rr.Body.String())
	}
	if syncCalls.Load() != 1 {
		t.Fatalf("SyncKey calls = %d, want 1", syncCalls.Load())
	}
	vAfter := core.Snapshot().Version
	if vAfter != vBefore+1 {
		t.Fatalf("snapshot version incremented by %d (from %d to %d), want exactly 1 rebuild", vAfter-vBefore, vBefore, vAfter)
	}
}

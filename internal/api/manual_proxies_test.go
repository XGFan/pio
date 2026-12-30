package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/guofan/pio/internal/api"
	"github.com/guofan/pio/internal/auth"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	"github.com/guofan/pio/internal/ws"
)

func newManualProxyTestEnv(t *testing.T) (http.Handler, *sql.DB, []byte, *routing.Core) {
	t.Helper()
	ctx := context.Background()
	db := store.MustOpenInMemoryTest(t)
	mk := subKey()
	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}
	h := api.New(api.Deps{
		DB:        db.DB,
		MasterKey: mk,
		Core:      core,
		Registry:  registry.New(),
		Hub:       ws.NewHub(nil),
		DenyList:  auth.New(nil),
	}).Handler()
	return h, db.DB, mk, core
}

func TestPatchManualProxy_RejectsEndpointChangeWithoutPassword(t *testing.T) {
	h, db, mk, core := newManualProxyTestEnv(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db, mk, repo.ManualProxyInput{
		Name: "canary", Host: "127.0.0.1", Port: 18080, Protocol: repo.ProtocolHTTP,
		Username: "canary-user", Password: "CANARY_SECRET_PASS_123",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		body string
	}{
		{
			name: "host change",
			body: `{"name":"canary","host":"127.0.0.2","port":18080,"protocol":"http","username":"canary-user","password":""}`,
		},
		{
			name: "port change",
			body: `{"name":"canary","host":"127.0.0.1","port":19090,"protocol":"http","username":"canary-user","password":""}`,
		},
		{
			name: "protocol change",
			body: `{"name":"canary","host":"127.0.0.1","port":18080,"protocol":"https","username":"canary-user","password":""}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPatch, "/api/v1/manual-proxies/"+id, strings.NewReader(tc.body))
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
			}
			var resp map[string]string
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if !strings.Contains(strings.ToLower(resp["error"]), "password") {
				t.Errorf("error message %q should mention password re-entry", resp["error"])
			}

			// Routing snapshot and DB must still point to the original endpoint.
			up := core.Snapshot().Upstreams[id]
			if up == nil || up.Host != "127.0.0.1" || up.Port != 18080 || up.Protocol != repo.ProtocolHTTP {
				t.Fatalf("routing snapshot mutated after rejected PATCH: %+v", up)
			}
		})
	}
}

func TestPatchManualProxy_MetadataOnlyPreservesPassword(t *testing.T) {
	h, db, mk, core := newManualProxyTestEnv(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db, mk, repo.ManualProxyInput{
		Name: "orig", Host: "127.0.0.1", Port: 1080, Protocol: repo.ProtocolSOCKS5,
		Username: "alice", Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}

	body := `{"name":"renamed","host":"127.0.0.1","port":1080,"protocol":"socks5","username":"alice","password":"","udp_supported":true,"bind_supported":true}`
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPatch, "/api/v1/manual-proxies/"+id, strings.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}

	up := core.Snapshot().Upstreams[id]
	if up == nil || up.ManualName != "renamed" || !up.UDPSupported || !up.BindSupported || up.Password != "secret" {
		t.Fatalf("unexpected snapshot after metadata edit: %+v", up)
	}
}

func TestPatchManualProxy_ClearUsernameClearsPassword(t *testing.T) {
	h, db, mk, core := newManualProxyTestEnv(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db, mk, repo.ManualProxyInput{
		Name: "auth", Host: "127.0.0.1", Port: 8080, Protocol: repo.ProtocolHTTP,
		Username: "alice", Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}

	body := `{"name":"auth","host":"127.0.0.1","port":8080,"protocol":"http","username":"","password":""}`
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPatch, "/api/v1/manual-proxies/"+id, strings.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}

	up := core.Snapshot().Upstreams[id]
	if up == nil || up.Username != "" || up.Password != "" {
		t.Fatalf("expected cleared creds in snapshot, got %+v", up)
	}
	row, err := repo.GetUpstream(ctx, db, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(row.EncryptedPassword) != 0 {
		t.Fatalf("expected empty encrypted_password in DB, got %d bytes", len(row.EncryptedPassword))
	}
}

func TestPatchManualProxy_EndpointChangeAllowedWithNewPasswordOrNoPassword(t *testing.T) {
	h, db, mk, core := newManualProxyTestEnv(t)
	ctx := context.Background()

	// 1. Authenticated proxy: endpoint change with re-entered password succeeds.
	authID, err := repo.InsertManualProxy(ctx, db, mk, repo.ManualProxyInput{
		Name: "auth", Host: "127.0.0.1", Port: 8080, Protocol: repo.ProtocolHTTP,
		Username: "alice", Password: "old",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 2. Passwordless proxy: endpoint change with empty password succeeds.
	plainID, err := repo.InsertManualProxy(ctx, db, mk, repo.ManualProxyInput{
		Name: "plain", Host: "127.0.0.1", Port: 8081, Protocol: repo.ProtocolHTTP,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(
		http.MethodPatch,
		"/api/v1/manual-proxies/"+authID,
		strings.NewReader(`{"name":"auth","host":"127.0.0.2","port":9090,"protocol":"https","username":"alice","password":"new"}`),
	))
	if rr.Code != http.StatusOK {
		t.Fatalf("auth endpoint change with password: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := core.Snapshot().Upstreams[authID]; got.Host != "127.0.0.2" || got.Port != 9090 || got.Protocol != repo.ProtocolHTTPS || got.Password != "new" {
		t.Fatalf("auth upstream not updated: %+v", got)
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(
		http.MethodPatch,
		"/api/v1/manual-proxies/"+plainID,
		strings.NewReader(`{"name":"plain","host":"127.0.0.3","port":9091,"protocol":"socks5","username":"","password":""}`),
	))
	if rr.Code != http.StatusOK {
		t.Fatalf("plain endpoint change without password: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := core.Snapshot().Upstreams[plainID]; got.Host != "127.0.0.3" || got.Port != 9091 || got.Protocol != repo.ProtocolSOCKS5 || got.Password != "" {
		t.Fatalf("plain upstream not updated: %+v", got)
	}
}

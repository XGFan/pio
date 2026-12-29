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

type rulesEnv struct {
	h   http.Handler
	reg *registry.ConnectionRegistry
	up  map[string]string // name -> upstream id
}

// newRulesEnv seeds user "alice" whose default mapping is manual proxy "A",
// plus a second manual proxy "B", and a hydrated routing core.
func newRulesEnv(t *testing.T) *rulesEnv {
	t.Helper()
	ctx := context.Background()
	db := store.MustOpenInMemoryTest(t)
	t.Cleanup(func() { _ = db.Close() })
	mk := subKey()

	up := map[string]string{}
	for i, name := range []string{"A", "B"} {
		id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
			Name: name, Host: "127.0.0.1", Port: 9000 + i, Protocol: repo.ProtocolHTTP,
		})
		if err != nil {
			t.Fatal(err)
		}
		up[name] = id
	}
	if err := repo.InsertLocalUser(ctx, db.DB, "alice", "pw", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.ExecContext(ctx,
		`UPDATE local_users SET upstream_proxy_id = ? WHERE username = 'alice'`, up["A"]); err != nil {
		t.Fatal(err)
	}
	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	reg := registry.New()
	h := api.New(api.Deps{
		DB: db.DB, MasterKey: mk, Core: core, Registry: reg,
		Hub: ws.NewHub(nil), DenyList: auth.New(nil),
	}).Handler()
	return &rulesEnv{h: h, reg: reg, up: up}
}

func (e *rulesEnv) do(method, path, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rr
}

func TestRules_PutThenGetNormalizes(t *testing.T) {
	e := newRulesEnv(t)
	rr := e.do("PUT", "/api/v1/users/alice/rules",
		`{"rules":[{"domain":"*.Example.COM.","upstream_proxy_id":"`+e.up["B"]+`"}]}`)
	if rr.Code != 200 {
		t.Fatalf("PUT = %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("GET", "/api/v1/users/alice/rules", "")
	var out struct {
		Rules []struct {
			Domain          string  `json:"domain"`
			UpstreamProxyID *string `json:"upstream_proxy_id"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if rr.Code != 200 || len(out.Rules) != 1 || out.Rules[0].Domain != "example.com" ||
		out.Rules[0].UpstreamProxyID == nil || *out.Rules[0].UpstreamProxyID != e.up["B"] {
		t.Fatalf("GET = %d %s", rr.Code, rr.Body.String())
	}
}

func TestRules_GetEmptyIsArray(t *testing.T) {
	e := newRulesEnv(t)
	rr := e.do("GET", "/api/v1/users/alice/rules", "")
	if rr.Code != 200 || strings.TrimSpace(rr.Body.String()) != `{"rules":[]}` {
		t.Fatalf("GET = %d %s", rr.Code, rr.Body.String())
	}
}

func TestRules_MultiUserIsolation(t *testing.T) {
	e := newRulesEnv(t)
	// Create bob and charlie via the API so routing core stays in sync.
	for _, u := range []string{"bob", "charlie"} {
		if rr := e.do("POST", "/api/v1/users", `{"username":"`+u+`","password":"pw"}`); rr.Code != 201 {
			t.Fatalf("create %s = %d %s", u, rr.Code, rr.Body.String())
		}
	}
	if rr := e.do("PUT", "/api/v1/users/alice/rules",
		`{"rules":[{"domain":"z.com","upstream_proxy_id":"`+e.up["B"]+`"},{"domain":"a.com","upstream_proxy_id":"`+e.up["A"]+`"}]}`); rr.Code != 200 {
		t.Fatalf("PUT alice = %d %s", rr.Code, rr.Body.String())
	}
	if rr := e.do("PUT", "/api/v1/users/bob/rules",
		`{"rules":[{"domain":"bob.org","upstream_proxy_id":"`+e.up["B"]+`"}]}`); rr.Code != 200 {
		t.Fatalf("PUT bob = %d %s", rr.Code, rr.Body.String())
	}

	rr := e.do("GET", "/api/v1/users/alice/rules", "")
	var out struct {
		Rules []struct {
			Domain string `json:"domain"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if rr.Code != 200 || len(out.Rules) != 2 || out.Rules[0].Domain != "a.com" || out.Rules[1].Domain != "z.com" {
		t.Fatalf("GET alice = %d %s", rr.Code, rr.Body.String())
	}

	rr = e.do("GET", "/api/v1/users/charlie/rules", "")
	if rr.Code != 200 || strings.TrimSpace(rr.Body.String()) != `{"rules":[]}` {
		t.Fatalf("GET charlie = %d %s", rr.Code, rr.Body.String())
	}
}

func TestRules_PutValidation(t *testing.T) {
	e := newRulesEnv(t)
	b := e.up["B"]
	cases := []struct {
		name, user, body string
		want             int
	}{
		{"invalid domain", "alice", `{"rules":[{"domain":"bad domain!","upstream_proxy_id":"` + b + `"}]}`, 400},
		{"bad json", "alice", `{`, 400},
		{"unknown user", "nobody", `{"rules":[{"domain":"a.com","upstream_proxy_id":"` + b + `"}]}`, 404},
		{"unknown upstream", "alice", `{"rules":[{"domain":"a.com","upstream_proxy_id":"nope"}]}`, 400},
		{"null upstream", "alice", `{"rules":[{"domain":"a.com","upstream_proxy_id":null}]}`, 400},
		{"missing upstream", "alice", `{"rules":[{"domain":"a.com"}]}`, 400},
		{"duplicate", "alice", `{"rules":[{"domain":"+.a.com","upstream_proxy_id":"` + b + `"},{"domain":"a.com","upstream_proxy_id":"` + b + `"}]}`, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rr := e.do("PUT", "/api/v1/users/"+c.user+"/rules", c.body)
			if rr.Code != c.want {
				t.Fatalf("got %d, want %d: %s", rr.Code, c.want, rr.Body.String())
			}
		})
	}
	rr := e.do("PUT", "/api/v1/users/alice/rules", `{"rules":[{"domain":"bad domain!","upstream_proxy_id":"`+b+`"}]}`)
	if !strings.Contains(rr.Body.String(), `invalid rule domain \"bad domain!\"`) {
		t.Fatalf("message = %s", rr.Body.String())
	}
	if rr := e.do("GET", "/api/v1/users/nobody/rules", ""); rr.Code != 404 {
		t.Fatalf("GET unknown user = %d", rr.Code)
	}
}

func TestRules_ListUsersIncludesRules(t *testing.T) {
	e := newRulesEnv(t)
	e.do("PUT", "/api/v1/users/alice/rules", `{"rules":[{"domain":"a.com","upstream_proxy_id":"`+e.up["B"]+`"}]}`)
	rr := e.do("GET", "/api/v1/users", "")
	var out []struct {
		Rules []struct {
			Domain string `json:"domain"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || len(out[0].Rules) != 1 || out[0].Rules[0].Domain != "a.com" {
		t.Fatalf("users = %s", rr.Body.String())
	}
}

func TestRules_ReferenceBlocksDelete(t *testing.T) {
	e := newRulesEnv(t)
	e.do("PUT", "/api/v1/users/alice/rules", `{"rules":[{"domain":"a.com","upstream_proxy_id":"`+e.up["B"]+`"}]}`)
	if rr := e.do("DELETE", "/api/v1/manual-proxies/"+e.up["B"], ""); rr.Code != 409 {
		t.Fatalf("manual delete = %d, want 409: %s", rr.Code, rr.Body.String())
	}
}

func TestRules_ReferenceBlocksKeyDelete(t *testing.T) {
	ctx := context.Background()
	db := store.MustOpenInMemoryTest(t)
	t.Cleanup(func() { _ = db.Close() })
	mk := subKey()
	seedSubUpstream(t, db, mk, "aaaaaaaaaaaaaaaa", "US-A-01")
	if err := repo.InsertLocalUser(ctx, db.DB, "alice", "pw", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.ExecContext(ctx,
		`INSERT INTO user_rules (username, domain, upstream_proxy_id) VALUES ('alice', 'a.com', 'aaaaaaaaaaaaaaaa')`); err != nil {
		t.Fatal(err)
	}
	var keyID int64
	if err := db.DB.QueryRow(`SELECT source_api_key_id FROM upstream_proxies WHERE id = 'aaaaaaaaaaaaaaaa'`).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	inUse, refs, err := repo.HasReferencingUsersForKey(ctx, db.DB, keyID)
	if err != nil || !inUse || len(refs) != 1 || refs[0].Username != "alice" {
		t.Fatalf("inUse=%v refs=%+v err=%v", inUse, refs, err)
	}
}

func TestRules_PutClosesOnlyReroutedConnections(t *testing.T) {
	e := newRulesEnv(t)
	a, b := e.up["A"], e.up["B"]
	// Start: old.com is rule-routed to B (default is A).
	if rr := e.do("PUT", "/api/v1/users/alice/rules",
		`{"rules":[{"domain":"old.com","upstream_proxy_id":"`+b+`"}]}`); rr.Code != 200 {
		t.Fatalf("seed PUT = %d %s", rr.Code, rr.Body.String())
	}

	reg := func(proto, target, upstream, rule string) *atomic.Bool {
		cancelled := &atomic.Bool{}
		e.reg.Register(&registry.ActiveConnection{
			Username: "alice", UpstreamID: upstream, Protocol: proto, Target: target, Rule: rule,
			CancelFunc: func() { cancelled.Store(true) },
		})
		return cancelled
	}
	rerouted := reg("http", "b.com:443", a, "")             // default -> rule to B
	unaffected := reg("http", "c.com:443", a, "")           // still default
	alreadyOK := reg("socks5", "b.com:443", b, "b.com")     // already on the new rule
	ruleRemoved := reg("http", "old.com:443", b, "old.com") // rule dropped, default A
	udp := reg("socks5-udp", "b.com:443", a, "")            // never rule-routed

	rr := e.do("PUT", "/api/v1/users/alice/rules",
		`{"rules":[{"domain":"b.com","upstream_proxy_id":"`+b+`"}]}`)
	if rr.Code != 200 {
		t.Fatalf("PUT = %d %s", rr.Code, rr.Body.String())
	}
	var out struct {
		Closed int `json:"closed_connections"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &out)

	for name, c := range map[string]struct {
		got  *atomic.Bool
		want bool
	}{
		"rerouted":     {rerouted, true},
		"ruleRemoved":  {ruleRemoved, true},
		"unaffected":   {unaffected, false},
		"alreadyOK":    {alreadyOK, false},
		"udpUntouched": {udp, false},
	} {
		if c.got.Load() != c.want {
			t.Errorf("%s cancelled = %v, want %v", name, c.got.Load(), c.want)
		}
	}
	if out.Closed != 2 {
		t.Errorf("closed_connections = %d, want 2", out.Closed)
	}
}

// TestRules_SameUpstreamRuleKindChange covers a rule-routed connection whose
// rule is removed while the default points at the same upstream: the route
// kind changed, so it is still closed.
func TestRules_SameUpstreamRuleKindChange(t *testing.T) {
	e := newRulesEnv(t)
	a := e.up["A"]
	e.do("PUT", "/api/v1/users/alice/rules", `{"rules":[{"domain":"x.com","upstream_proxy_id":"`+a+`"}]}`)
	cancelled := &atomic.Bool{}
	e.reg.Register(&registry.ActiveConnection{
		Username: "alice", UpstreamID: a, Protocol: "http", Target: "x.com:80", Rule: "x.com",
		CancelFunc: func() { cancelled.Store(true) },
	})
	rr := e.do("PUT", "/api/v1/users/alice/rules", `{"rules":[]}`)
	if rr.Code != 200 || !cancelled.Load() {
		t.Fatalf("PUT = %d, cancelled = %v", rr.Code, cancelled.Load())
	}
}

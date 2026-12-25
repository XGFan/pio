package routing

import (
	"context"
	"fmt"
	"testing"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/store"
)

func setupIndexedCore(t *testing.T) (*Core, string, string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.OpenInMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	mk := make([]byte, crypto.MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 11)
	}
	keyID, err := repo.InsertApiKey(ctx, db, mk, "K", "sk_idx")
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := crypto.Encrypt(mk, []byte("pw"), crypto.ColumnAAD("upstream_proxies.encrypted_password"))

	const upDef = "up-def-000000001"
	const upAlt = "up-alt-000000002"
	for _, id := range []string{upDef, upAlt} {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO upstream_proxies (id, source_api_key_id, host, port, username, encrypted_password, protocol,
				display_name, country_code, last_seen_at)
			 VALUES (?, ?, '127.0.0.1', 9999, 'upU', ?, 'http', ?, 'US', datetime('now'))`,
			id, keyID, enc, "disp-"+id); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.InsertLocalUser(ctx, db, "alice", "pw", ""); err != nil {
		t.Fatal(err)
	}
	defID := upDef
	if err := repo.UpdateLocalUserMapping(ctx, db, "alice", &defID); err != nil {
		t.Fatal(err)
	}

	core := NewCore(db, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	return core, upDef, upAlt
}

func TestRuleIndexLifecycleAndMatching(t *testing.T) {
	ctx := context.Background()
	core, upDef, upAlt := setupIndexedCore(t)

	// SwapUserRules builds ruleIndex with both domains and IPs.
	alt := upAlt
	def := upDef
	specs := []model.UserRule{
		{Username: "alice", Domain: "jable.tv", UpstreamProxyID: &alt},
		{Username: "alice", Domain: "cdn.jable.tv", UpstreamProxyID: &def},
		{Username: "alice", Domain: "1.2.3.4", UpstreamProxyID: &alt},
		{Username: "alice", Domain: "2001:db8::1", UpstreamProxyID: &alt},
	}
	_, u, err := core.SwapUserRules(ctx, "alice", specs)
	if err != nil {
		t.Fatalf("SwapUserRules: %v", err)
	}
	if u.ruleIndex == nil {
		t.Fatal("expected non-nil ruleIndex after SwapUserRules")
	}
	if len(u.ruleIndex.domains) != 2 || len(u.ruleIndex.ips) != 2 {
		t.Fatalf("unexpected index sizes: domains=%d ips=%d", len(u.ruleIndex.domains), len(u.ruleIndex.ips))
	}

	// Verify indexed matching semantics across MatchRule, RouteFor, and RouteForTarget.
	cases := []struct {
		target, wantRule, wantUp string
		wantOK                   bool
	}{
		{"jable.tv:443", "jable.tv", upAlt, true},
		{"WWW.Jable.TV.:443", "jable.tv", upAlt, true},
		{"a.cdn.jable.tv:443", "cdn.jable.tv", upDef, true},
		{"notjable.tv:443", "", upDef, true},
		{"jable.tv.evil.com:443", "", upDef, true},
		{"1.2.3.4:443", "1.2.3.4", upAlt, true},
		{"[::ffff:1.2.3.4]:443", "1.2.3.4", upAlt, true},
		{"11.2.3.4:443", "", upDef, true},
		{"[2001:DB8::1]:443", "2001:db8::1", upAlt, true},
	}
	for _, tc := range cases {
		id, rule, ok := u.RouteForTarget(tc.target)
		if id != tc.wantUp || rule != tc.wantRule || ok != tc.wantOK {
			t.Errorf("RouteForTarget(%q) = (%q, %q, %v); want (%q, %q, %v)", tc.target, id, rule, ok, tc.wantUp, tc.wantRule, tc.wantOK)
		}
		id2, rule2, ok2 := u.RouteFor(TargetHost(tc.target))
		if id2 != tc.wantUp || rule2 != tc.wantRule || ok2 != tc.wantOK {
			t.Errorf("RouteFor(TargetHost(%q)) = (%q, %q, %v); want (%q, %q, %v)", tc.target, id2, rule2, ok2, tc.wantUp, tc.wantRule, tc.wantOK)
		}
	}

	// SwapUserMapping (remap and unmap) preserves the immutable ruleIndex pointer unchanged.
	idxBefore := u.ruleIndex
	if err := core.SwapUserMapping(ctx, "alice", upAlt, nil); err != nil {
		t.Fatalf("SwapUserMapping remap: %v", err)
	}
	uRemapped := core.Snapshot().Users["alice"]
	if uRemapped.ruleIndex != idxBefore {
		t.Fatal("SwapUserMapping (remap) did not preserve ruleIndex pointer")
	}
	if err := core.SwapUserMapping(ctx, "alice", "", nil); err != nil {
		t.Fatalf("SwapUserMapping unmap: %v", err)
	}
	uUnmapped := core.Snapshot().Users["alice"]
	if uUnmapped.ruleIndex != idxBefore {
		t.Fatal("SwapUserMapping (unmap) did not preserve ruleIndex pointer")
	}

	// Hydrate rebuilds ruleIndex from SQLite.
	if err := core.Hydrate(ctx); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}
	uHydrated := core.Snapshot().Users["alice"]
	if uHydrated.ruleIndex == nil || len(uHydrated.ruleIndex.domains) != 2 || len(uHydrated.ruleIndex.ips) != 2 {
		t.Fatalf("Hydrate did not rebuild ruleIndex: %+v", uHydrated.ruleIndex)
	}

	// Delete upAlt from SQLite and verify RebuildAfterSync marks its rules broken in the index.
	if _, err := core.DB().ExecContext(ctx, `DELETE FROM upstream_proxies WHERE id = ?`, upAlt); err != nil {
		t.Fatalf("delete upstream: %v", err)
	}
	if err := core.RebuildAfterSync(ctx, nil); err != nil {
		t.Fatalf("RebuildAfterSync: %v", err)
	}
	uSynced := core.Snapshot().Users["alice"]
	if uSynced.ruleIndex == nil {
		t.Fatal("RebuildAfterSync produced nil ruleIndex")
	}
	if _, r, ok := uSynced.RouteFor("www.jable.tv"); ok || r != "jable.tv" {
		t.Errorf("after upstream delete, RouteFor(www.jable.tv) = (_, %q, %v); want (_, %q, false)", r, ok, "jable.tv")
	}

	// RebuildForUpstreamChange also rebuilds ruleIndex.
	if err := core.RebuildForUpstreamChange(ctx, upDef, nil); err != nil {
		t.Fatalf("RebuildForUpstreamChange: %v", err)
	}
	uRebuilt := core.Snapshot().Users["alice"]
	if uRebuilt.ruleIndex == nil {
		t.Fatal("RebuildForUpstreamChange produced nil ruleIndex")
	}
	if id, r, ok := uRebuilt.RouteFor("a.cdn.jable.tv"); !ok || id != upDef || r != "cdn.jable.tv" {
		t.Errorf("after RebuildForUpstreamChange, RouteFor(a.cdn.jable.tv) = (%q, %q, %v); want (%q, %q, true)", id, r, ok, upDef, "cdn.jable.tv")
	}
}

func TestIndexedMatchRuleZeroAllocs(t *testing.T) {
	ctx := context.Background()
	core, _, upAlt := setupIndexedCore(t)

	alt := upAlt
	specs := make([]model.UserRule, 1000)
	for i := range specs {
		specs[i] = model.UserRule{
			Username:        "alice",
			Domain:          fmt.Sprintf("rule%04d.example.com", i),
			UpstreamProxyID: &alt,
		}
	}
	_, u, err := core.SwapUserRules(ctx, "alice", specs)
	if err != nil {
		t.Fatalf("SwapUserRules: %v", err)
	}

	if allocs := testing.AllocsPerRun(100, func() {
		if r := u.MatchRule("a.b.rule0999.example.com"); r == nil || r.Domain != "rule0999.example.com" {
			t.Fatal("expected rule0999.example.com match")
		}
	}); allocs != 0 {
		t.Errorf("MatchRule allocated %.0f times/op; want 0", allocs)
	}

	if allocs := testing.AllocsPerRun(100, func() {
		if r := u.MatchTarget("a.b.unmatched.example.org:443"); r != nil {
			t.Fatalf("unexpected match: %v", r)
		}
	}); allocs != 0 {
		t.Errorf("MatchTarget allocated %.0f times/op; want 0", allocs)
	}
}

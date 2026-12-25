package tunnel_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	"github.com/guofan/pio/internal/tunnel"
)

func setupRuleBench(tb testing.TB, ruleCount int) (*routing.Core, *tunnel.Manager, *tunnel.Route, string) {
	tb.Helper()
	ctx := context.Background()
	db, err := store.OpenInMemory(ctx)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	mk := make([]byte, crypto.MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 7)
	}
	keyID, err := repo.InsertApiKey(ctx, db, mk, "B", "sk_bench")
	if err != nil {
		tb.Fatal(err)
	}
	enc, _ := crypto.Encrypt(mk, []byte("pw"), crypto.ColumnAAD("upstream_proxies.encrypted_password"))
	const defUp = "up-default-0001"
	const ruleUp = "up-rule-0000002"
	for _, id := range []string{defUp, ruleUp} {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO upstream_proxies (id, source_api_key_id, host, port, username, encrypted_password, protocol,
				display_name, country_code, last_seen_at)
			 VALUES (?, ?, '127.0.0.1', 9999, 'upU', ?, 'http', ?, 'US', datetime('now'))`,
			id, keyID, enc, "disp-"+id); err != nil {
			tb.Fatal(err)
		}
	}
	if err := repo.InsertLocalUser(ctx, db, "alice", "alicepw", ""); err != nil {
		tb.Fatal(err)
	}
	upID := defUp
	if err := repo.UpdateLocalUserMapping(ctx, db, "alice", &upID); err != nil {
		tb.Fatal(err)
	}

	core := routing.NewCore(db, mk)
	if err := core.Hydrate(ctx); err != nil {
		tb.Fatal(err)
	}

	if ruleCount > 0 {
		rUp := ruleUp
		specs := make([]model.UserRule, ruleCount)
		for i := range ruleCount {
			specs[i] = model.UserRule{
				Username:        "alice",
				Domain:          fmt.Sprintf("rule%04d.example.com", i),
				UpstreamProxyID: &rUp,
			}
		}
		if _, _, err := core.SwapUserRules(ctx, "alice", specs); err != nil {
			tb.Fatal(err)
		}
	}

	mgr := tunnel.New(core)
	route, err := mgr.AcquireRoute(ctx, "alice", "alicepw")
	if err != nil {
		tb.Fatal(err)
	}
	return core, mgr, route, ruleUp
}

func BenchmarkRouteForAndStale(b *testing.B) {
	for _, n := range []int{0, 10, 100, 1000} {
		b.Run(fmt.Sprintf("rules=%d", n), func(b *testing.B) {
			_, mgr, route, _ := setupRuleBench(b, n)
			const target = "sub.miss.unmatched.example.org:443"
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				hop, err := route.For(target)
				if err != nil {
					b.Fatal(err)
				}
				if mgr.Stale(route, hop, target) {
					b.Fatal("unexpected stale")
				}
			}
		})
	}
}

func TestManagerStaleFastPathAndInvalidation(t *testing.T) {
	ctx := context.Background()
	core, mgr, route, ruleUp := setupRuleBench(t, 100)

	const target = "sub.rule0042.example.com:443"
	hop, err := route.For(target)
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	if hop.Rule != "rule0042.example.com" || hop.Upstream.ID != ruleUp {
		t.Fatalf("unexpected hop: %+v", hop)
	}

	// Regression check for the pointer-equality fast path:
	// 1. When state.Users[username] == r.user, Stale returns false without
	//    re-evaluating RouteFor (so even a mismatched target returns false).
	if mgr.Stale(route, hop, "unmatched.example.org:443") {
		t.Fatal("Stale re-evaluated RouteFor despite unchanged *ResolvedUser pointer")
	}
	// 2. Unchanged Stale performs zero allocations even on an uppercase target
	//    (TargetHost would allocate via strings.ToLower if called).
	if allocs := testing.AllocsPerRun(100, func() {
		if mgr.Stale(route, hop, "UPPER.Rule0042.Example.Com:443") {
			t.Fatal("unexpected stale")
		}
	}); allocs != 0 {
		t.Errorf("unchanged Stale allocated %.0f times/op; want 0", allocs)
	}

	// SwapUserRules replaces *ResolvedUser → Stale detects the change.
	if _, _, err := core.SwapUserRules(ctx, "alice", nil); err != nil {
		t.Fatalf("SwapUserRules: %v", err)
	}
	if !mgr.Stale(route, hop, target) {
		t.Error("Stale did not detect SwapUserRules removing matched rule")
	}

	// Re-acquire on default route, then SwapUserMapping → Stale detects the change.
	route2, err := mgr.AcquireRoute(ctx, "alice", "alicepw")
	if err != nil {
		t.Fatalf("AcquireRoute: %v", err)
	}
	hop2, err := route2.For("unmatched.example.org:443")
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	if err := core.SwapUserMapping(ctx, "alice", ruleUp, nil); err != nil {
		t.Fatalf("SwapUserMapping: %v", err)
	}
	if !mgr.Stale(route2, hop2, "unmatched.example.org:443") {
		t.Error("Stale did not detect SwapUserMapping changing default upstream")
	}

	// Re-acquire, then delete upstream and run RebuildAfterSync → Stale detects brokenness.
	route3, err := mgr.AcquireRoute(ctx, "alice", "alicepw")
	if err != nil {
		t.Fatalf("AcquireRoute: %v", err)
	}
	hop3, err := route3.For("unmatched.example.org:443")
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	if _, err := core.DB().ExecContext(ctx, `DELETE FROM upstream_proxies WHERE id = ?`, ruleUp); err != nil {
		t.Fatalf("delete upstream: %v", err)
	}
	if err := core.RebuildAfterSync(ctx, nil); err != nil {
		t.Fatalf("RebuildAfterSync: %v", err)
	}
	if !mgr.Stale(route3, hop3, "unmatched.example.org:443") {
		t.Error("Stale did not detect RebuildAfterSync breaking upstream")
	}

	// RebuildForUpstreamChange also replaces *ResolvedUser and triggers stale detection.
	if err := core.RebuildForUpstreamChange(ctx, ruleUp, nil); err != nil {
		t.Fatalf("RebuildForUpstreamChange: %v", err)
	}
	if !mgr.Stale(route3, hop3, "unmatched.example.org:443") {
		t.Error("Stale did not detect RebuildForUpstreamChange breaking upstream")
	}
}

func TestRouteForZeroAllocRegression(t *testing.T) {
	_, mgr, route, ruleUp := setupRuleBench(t, 1000)

	if allocs := testing.AllocsPerRun(100, func() {
		hop, err := route.For("a.b.rule0999.example.com:443")
		if err != nil || hop.Upstream.ID != ruleUp || hop.Rule != "rule0999.example.com" {
			t.Fatalf("unexpected For result: %+v, %v", hop, err)
		}
		if mgr.Stale(route, hop, "a.b.rule0999.example.com:443") {
			t.Fatal("unexpected stale")
		}
	}); allocs != 0 {
		t.Errorf("Route.For + Stale at 1000 rules allocated %.0f times/op; want 0", allocs)
	}
}

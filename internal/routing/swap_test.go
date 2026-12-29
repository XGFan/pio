package routing_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	"go.uber.org/goleak"
)

func insertManual(t *testing.T, db *store.DBHandle, mk []byte, name, host string, port int, user, pass string) string {
	t.Helper()
	id, err := repo.InsertManualProxy(context.Background(), db.DB, mk, repo.ManualProxyInput{
		Name: name, Host: host, Port: port, Protocol: repo.ProtocolHTTP,
		Username: user, Password: pass,
	})
	if err != nil {
		t.Fatalf("InsertManualProxy(%s): %v", name, err)
	}
	return id
}

func insertWebshareUpstream(t *testing.T, db *store.DBHandle, mk []byte, keyID int64, id, displayName, host string, port int, pass string) {
	t.Helper()
	encPwd, err := crypto.Encrypt(mk, []byte(pass), crypto.ColumnAAD("upstream_proxies.encrypted_password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.ExecContext(context.Background(), `
		INSERT INTO upstream_proxies
			(id, source, source_api_key_id, host, port, username, encrypted_password, protocol,
			 display_name, country_code, city_name, last_seen_at)
		VALUES (?, 'webshare', ?, ?, ?, 'wsuser', ?, 'http', ?, 'US', '', datetime('now'))`,
		id, keyID, host, port, encPwd, displayName); err != nil {
		t.Fatal(err)
	}
}

func TestSwapUserLifecycle_ZeroDBReadsAndPreservesUnaffected(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	mk := mustMK(t)
	ctx := context.Background()

	_, upID, alice := seedRouting(t, db)

	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	// Close DB after Hydrate to prove none of the user/universal-password swaps touch SQLite.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s0 := core.Snapshot()
	aliceBefore := s0.Users[alice]
	aliceCGBefore := aliceBefore.CancelGroup

	// 1. SwapAddUser
	if err := core.SwapAddUser("bob", "bobpw"); err != nil {
		t.Fatalf("SwapAddUser: %v", err)
	}
	s1 := core.Snapshot()
	if s1.Version != s0.Version+1 {
		t.Fatalf("version = %d, want %d", s1.Version, s0.Version+1)
	}
	if s1.Users[alice] != aliceBefore || s1.Users[alice].CancelGroup != aliceCGBefore {
		t.Fatal("SwapAddUser did not share unaffected user pointer / CancelGroup")
	}
	bob := s1.Users["bob"]
	if bob == nil || bob.PasswordPlain != "bobpw" || !bob.Broken || bob.CancelGroup == nil {
		t.Fatalf("unexpected bob user: %+v", bob)
	}
	if _, exists := s0.Users["bob"]; exists {
		t.Fatal("previous snapshot was mutated by SwapAddUser")
	}

	// 2. SwapUserPassword
	bobCG := bob.CancelGroup
	if err := core.SwapUserPassword("bob", "bobpw2"); err != nil {
		t.Fatalf("SwapUserPassword: %v", err)
	}
	s2 := core.Snapshot()
	if s2.Version != s1.Version+1 {
		t.Fatalf("version = %d, want %d", s2.Version, s1.Version+1)
	}
	if s2.Users[alice] != aliceBefore || s2.Users[alice].CancelGroup != aliceCGBefore {
		t.Fatal("SwapUserPassword mutated unaffected user")
	}
	if s2.Users["bob"].PasswordPlain != "bobpw2" {
		t.Fatalf("PasswordPlain = %q, want bobpw2", s2.Users["bob"].PasswordPlain)
	}
	if s2.Users["bob"].CancelGroup != bobCG {
		t.Fatal("SwapUserPassword should preserve target CancelGroup")
	}
	if s1.Users["bob"].PasswordPlain != "bobpw" {
		t.Fatal("previous snapshot was mutated by SwapUserPassword")
	}
	if err := core.SwapUserPassword("ghost", "pw"); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("SwapUserPassword unknown = %v, want ErrNotFound", err)
	}

	// 3. SwapUniversalPassword
	if err := core.SwapUniversalPassword("univ-secret"); err != nil {
		t.Fatalf("SwapUniversalPassword: %v", err)
	}
	s3 := core.Snapshot()
	if s3.UniversalPwd != "univ-secret" {
		t.Fatalf("UniversalPwd = %q, want univ-secret", s3.UniversalPwd)
	}
	if s3.Users[alice] != aliceBefore || s3.Users[alice].UpstreamID != upID {
		t.Fatal("SwapUniversalPassword did not preserve users map")
	}
	if s2.UniversalPwd != "" {
		t.Fatal("previous snapshot was mutated by SwapUniversalPassword")
	}

	// 4. SwapDeleteUser cancels removed user's CancelGroup and leaves alice intact.
	if err := core.SwapDeleteUser("bob"); err != nil {
		t.Fatalf("SwapDeleteUser: %v", err)
	}
	s4 := core.Snapshot()
	if _, exists := s4.Users["bob"]; exists {
		t.Fatal("bob still present after SwapDeleteUser")
	}
	if s4.Users[alice] != aliceBefore || s4.Users[alice].CancelGroup != aliceCGBefore {
		t.Fatal("SwapDeleteUser affected alice")
	}
	select {
	case <-bobCG.Context().Done():
	default:
		t.Fatal("deleted user's CancelGroup was not cancelled")
	}
	select {
	case <-aliceCGBefore.Context().Done():
		t.Fatal("unaffected user's CancelGroup was cancelled")
	default:
	}
	if err := core.SwapDeleteUser("bob"); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("SwapDeleteUser unknown = %v, want ErrNotFound", err)
	}
}

func TestSwapUpstreamUpsertAndDelete_DisplayNameAmbiguityAndRules(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()
	mk := mustMK(t)
	ctx := context.Background()

	keyID, err := repo.InsertApiKey(ctx, db.DB, mk, "K", "sk")
	if err != nil {
		t.Fatal(err)
	}
	// Seed two webshare upstreams: ws1 ("SharedName") and ws2 ("UntouchedName").
	insertWebshareUpstream(t, db, mk, keyID, "ws1", "SharedName", "10.0.0.1", 8001, "wspw1")
	insertWebshareUpstream(t, db, mk, keyID, "ws2", "UntouchedName", "10.0.0.2", 8002, "wspw2")

	// Seed users: alice -> ws2 (unaffected default), bob -> manual proxy (added below).
	if err := repo.InsertLocalUser(ctx, db.DB, "alice", "apw", ""); err != nil {
		t.Fatal(err)
	}
	ws2ID := "ws2"
	if err := repo.UpdateLocalUserMapping(ctx, db.DB, "alice", &ws2ID); err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertLocalUser(ctx, db.DB, "bob", "bpw", ""); err != nil {
		t.Fatal(err)
	}

	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}

	s0 := core.Snapshot()
	untouchedRoute0 := s0.ByDisplayName["UntouchedName"]
	if untouchedRoute0 == nil || s0.ByDisplayName["SharedName"] == nil {
		t.Fatalf("initial ByDisplayName missing expected routes: %+v", s0.ByDisplayName)
	}
	alice0 := s0.Users["alice"]

	// Corrupt ws2's encrypted_password in SQLite so any full-table scan would fail decrypt!
	if _, err := db.DB.ExecContext(ctx, `UPDATE upstream_proxies SET encrypted_password = X'deadbeef' WHERE id = 'ws2'`); err != nil {
		t.Fatal(err)
	}

	// 1. Insert manual proxy "SharedName" -> collides with ws1, making "SharedName" ambiguous.
	manualID := insertManual(t, db, mk, "SharedName", "192.168.1.10", 3128, "mu", "mpw1")
	if err := core.SwapUpstreamUpsert(ctx, manualID, nil); err != nil {
		t.Fatalf("SwapUpstreamUpsert (insert): %v", err)
	}
	s1 := core.Snapshot()
	if s1.Upstreams[manualID] == nil || s1.Upstreams[manualID].Password != "mpw1" {
		t.Fatalf("inserted manual upstream not resolved: %+v", s1.Upstreams[manualID])
	}
	if _, ok := s1.ByDisplayName["SharedName"]; ok {
		t.Fatal("SharedName should be dropped when ambiguous (2 upstreams)")
	}
	if s1.ByDisplayName["UntouchedName"] != untouchedRoute0 {
		t.Fatal("UntouchedName route/CancelGroup should be preserved")
	}
	if s1.Users["alice"] != alice0 {
		t.Fatal("unaffected user alice should share pointer")
	}

	// Map bob -> manualID and give alice a domain rule pointing to manualID.
	if err := core.SwapUserMapping(ctx, "bob", manualID, nil); err != nil {
		t.Fatalf("SwapUserMapping(bob): %v", err)
	}
	if _, _, err := core.SwapUserRules(ctx, "alice", []model.UserRule{
		{Username: "alice", Domain: "example.com", UpstreamProxyID: &manualID},
	}); err != nil {
		t.Fatalf("SwapUserRules(alice): %v", err)
	}
	s2 := core.Snapshot()
	bobCGBefore := s2.Users["bob"].CancelGroup
	aliceCGBefore := s2.Users["alice"].CancelGroup

	// 2. Rename & update manual proxy to "UniqueManual" with new host/password.
	//    "SharedName" must be restored to ws1, "UniqueManual" must be added,
	//    bob's CancelGroup must rotate & cancel, and alice's rule must pick up new host/password.
	if err := repo.UpdateManualProxy(ctx, db.DB, mk, manualID, repo.ManualProxyInput{
		Name: "UniqueManual", Host: "192.168.1.20", Port: 3129, Protocol: repo.ProtocolHTTP,
		Username: "mu2", Password: "mpw2",
	}); err != nil {
		t.Fatal(err)
	}
	var changedUsers []string
	if err := core.SwapUpstreamUpsert(ctx, manualID, func(u, oldUp string) {
		changedUsers = append(changedUsers, u+":"+oldUp)
	}); err != nil {
		t.Fatalf("SwapUpstreamUpsert (update): %v", err)
	}
	s3 := core.Snapshot()
	if r := s3.ByDisplayName["SharedName"]; r == nil || r.Upstream.ID != "ws1" {
		t.Fatalf("SharedName should be restored to ws1, got %+v", r)
	}
	if r := s3.ByDisplayName["UniqueManual"]; r == nil || r.Upstream.ID != manualID || r.UpstreamPwd != "mpw2" {
		t.Fatalf("UniqueManual route wrong: %+v", r)
	}
	if s3.ByDisplayName["UntouchedName"] != untouchedRoute0 {
		t.Fatal("UntouchedName route/CancelGroup should still be preserved")
	}
	if len(changedUsers) != 1 || changedUsers[0] != "bob:"+manualID {
		t.Fatalf("onUpstreamChanged = %v, want [bob:%s]", changedUsers, manualID)
	}
	select {
	case <-bobCGBefore.Context().Done():
	default:
		t.Fatal("bob's old CancelGroup should be cancelled on upstream edit")
	}
	if s3.Users["bob"].CancelGroup == bobCGBefore || s3.Users["bob"].Upstream.Host != "192.168.1.20" || s3.Users["bob"].UpstreamPwd != "mpw2" {
		t.Fatalf("bob not updated properly: %+v", s3.Users["bob"])
	}
	// Alice's rule should be re-resolved with the updated upstream, while her default CG stays untouched.
	if s3.Users["alice"].CancelGroup != aliceCGBefore {
		t.Fatal("alice's default CancelGroup should stay unchanged when only a rule references manualID")
	}
	rule := s3.Users["alice"].MatchRule("sub.example.com")
	if rule == nil || rule.Broken || rule.Upstream.Host != "192.168.1.20" || rule.UpstreamPwd != "mpw2" {
		t.Fatalf("alice's rule not re-resolved: %+v", rule)
	}

	// 3. Edit manual proxy back to "SharedName" (making it ambiguous again), then delete it
	//    and verify "SharedName" is restored to ws1, bob becomes Broken & cancelled, and alice's rule becomes Broken.
	if err := repo.UpdateManualProxy(ctx, db.DB, mk, manualID, repo.ManualProxyInput{
		Name: "SharedName", Host: "192.168.1.20", Port: 3129, Protocol: repo.ProtocolHTTP,
		Username: "mu2", Password: "",
	}); err != nil {
		t.Fatal(err)
	}
	if err := core.SwapUpstreamUpsert(ctx, manualID, nil); err != nil {
		t.Fatalf("SwapUpstreamUpsert (back to SharedName): %v", err)
	}
	s4 := core.Snapshot()
	if _, ok := s4.ByDisplayName["SharedName"]; ok {
		t.Fatal("SharedName should be ambiguous again")
	}
	if _, ok := s4.ByDisplayName["UniqueManual"]; ok {
		t.Fatal("UniqueManual should be removed after rename")
	}
	bobCGBeforeDelete := s4.Users["bob"].CancelGroup

	var brokenUsers []string
	if err := core.SwapUpstreamDelete(manualID, func(u, oldUp string) {
		brokenUsers = append(brokenUsers, u+":"+oldUp)
	}); err != nil {
		t.Fatalf("SwapUpstreamDelete: %v", err)
	}
	s5 := core.Snapshot()
	if _, ok := s5.Upstreams[manualID]; ok {
		t.Fatal("deleted upstream still present")
	}
	if r := s5.ByDisplayName["SharedName"]; r == nil || r.Upstream.ID != "ws1" {
		t.Fatalf("SharedName should be restored to ws1 after delete, got %+v", r)
	}
	if s5.ByDisplayName["UntouchedName"] != untouchedRoute0 {
		t.Fatal("UntouchedName route/CancelGroup should remain preserved after delete")
	}
	if !s5.Users["bob"].Broken || s5.Users["bob"].Upstream != nil {
		t.Fatalf("bob should be Broken after delete: %+v", s5.Users["bob"])
	}
	if len(brokenUsers) != 1 || brokenUsers[0] != "bob:"+manualID {
		t.Fatalf("onMappingBroken = %v, want [bob:%s]", brokenUsers, manualID)
	}
	select {
	case <-bobCGBeforeDelete.Context().Done():
	default:
		t.Fatal("bob's CancelGroup should be cancelled on delete")
	}
	deletedRule := s5.Users["alice"].MatchRule("example.com")
	if deletedRule == nil || !deletedRule.Broken || deletedRule.Upstream != nil {
		t.Fatalf("alice's rule should be Broken after delete: %+v", deletedRule)
	}
}

func TestIncrementalSwapsAreRaceFree(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()
	mk := mustMK(t)
	ctx := context.Background()

	id := insertManual(t, db, mk, "m1", "127.0.0.1", 8080, "u", "p")
	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					snap := core.Snapshot()
					_ = len(snap.Users)
					_ = len(snap.Upstreams)
					_ = len(snap.ByDisplayName)
				}
			}
		}()
	}

	for i := range 50 {
		u := fmt.Sprintf("user-%d", i)
		if err := core.SwapAddUser(u, "pw1"); err != nil {
			t.Fatal(err)
		}
		if err := core.SwapUserPassword(u, "pw2"); err != nil {
			t.Fatal(err)
		}
		if err := core.SwapUniversalPassword(fmt.Sprintf("univ-%d", i)); err != nil {
			t.Fatal(err)
		}
		if err := core.SwapUpstreamUpsert(ctx, id, nil); err != nil {
			t.Fatal(err)
		}
		if err := core.SwapDeleteUser(u); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func seedBenchmarkDB(b *testing.B, numUsers, numUpstreams int) (*routing.Core, string) {
	b.Helper()
	ctx := context.Background()
	db, err := store.OpenInMemory(ctx)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })

	mk := make([]byte, crypto.MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 11)
	}
	keyID, err := repo.InsertApiKey(ctx, db, mk, "BenchKey", "sk_bench")
	if err != nil {
		b.Fatal(err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO upstream_proxies
			(id, source, source_api_key_id, host, port, username, encrypted_password, protocol,
			 display_name, country_code, city_name, last_seen_at)
		VALUES (?, 'webshare', ?, ?, ?, 'wsuser', ?, 'http', ?, 'US', '', datetime('now'))`)
	if err != nil {
		b.Fatal(err)
	}
	var firstID string
	for i := range numUpstreams {
		id := fmt.Sprintf("up-%06d", i)
		if i == 0 {
			firstID = id
		}
		enc, err := crypto.Encrypt(mk, []byte(fmt.Sprintf("pw-%06d", i)), crypto.ColumnAAD("upstream_proxies.encrypted_password"))
		if err != nil {
			b.Fatal(err)
		}
		if _, err := stmt.ExecContext(ctx, id, keyID, fmt.Sprintf("10.0.%d.%d", (i/250)%255, (i%250)+1), 10000+i, enc, fmt.Sprintf("US-%06d", i)); err != nil {
			b.Fatal(err)
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}

	manualID, err := repo.InsertManualProxy(ctx, db, mk, repo.ManualProxyInput{
		Name: "bench-manual", Host: "192.168.10.1", Port: 3128, Protocol: repo.ProtocolHTTP,
		Username: "mu", Password: "mpw",
	})
	if err != nil {
		b.Fatal(err)
	}

	for i := range numUsers {
		u := fmt.Sprintf("user-%03d", i)
		if err := repo.InsertLocalUser(ctx, db, u, "userpw", ""); err != nil {
			b.Fatal(err)
		}
		target := firstID
		if i == 0 {
			target = manualID
		}
		if err := repo.UpdateLocalUserMapping(ctx, db, u, &target); err != nil {
			b.Fatal(err)
		}
	}

	core := routing.NewCore(db, mk)
	if err := core.Hydrate(ctx); err != nil {
		b.Fatal(err)
	}
	return core, manualID
}

func BenchmarkControlPlane(b *testing.B) {
	const numUsers = 50
	ctx := context.Background()

	for _, n := range []int{100, 500, 2000} {
		b.Run(fmt.Sprintf("N=%d", n), func(b *testing.B) {
			core, manualID := seedBenchmarkDB(b, numUsers, n)

			b.Run("Hydrate", func(b *testing.B) {
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := core.Hydrate(ctx); err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("RebuildAfterSync", func(b *testing.B) {
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := core.RebuildAfterSync(ctx, nil); err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("SwapAddAndDeleteUser", func(b *testing.B) {
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := core.SwapAddUser("temp-bench-user", "pw"); err != nil {
						b.Fatal(err)
					}
					if err := core.SwapDeleteUser("temp-bench-user"); err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("SwapUserPassword", func(b *testing.B) {
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := core.SwapUserPassword("user-001", "newpw"); err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("SwapUniversalPassword", func(b *testing.B) {
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := core.SwapUniversalPassword("univ-pw"); err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("SwapUpstreamUpsert", func(b *testing.B) {
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := core.SwapUpstreamUpsert(ctx, manualID, nil); err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("SwapUpstreamDelete", func(b *testing.B) {
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := core.SwapUpstreamDelete(manualID, nil); err != nil {
						b.Fatal(err)
					}
				}
				b.StopTimer()
				if err := core.SwapUpstreamUpsert(ctx, manualID, nil); err != nil {
					b.Fatal(err)
				}
			})
		})
	}
}

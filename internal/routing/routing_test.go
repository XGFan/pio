package routing_test

import (
	"context"
	"sync"
	"testing"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	"go.uber.org/goleak"
)

func mustMK(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, crypto.MasterKeySize)
	for i := range k {
		k[i] = byte(i + 7)
	}
	return k
}

// seedRouting inserts one key, one upstream, and one local_user mapped to
// the upstream. Returns ids needed by the test.
func seedRouting(t *testing.T, db *store.DBHandle) (apiKeyID int64, upstreamID, username string) {
	t.Helper()
	ctx := context.Background()
	mk := mustMK(t)
	id, err := repo.InsertApiKey(ctx, db.DB, mk, "Premium", "sk_test")
	if err != nil {
		t.Fatal(err)
	}
	apiKeyID = id

	encPwd, err := crypto.Encrypt(mk, []byte("upstream-pw"), crypto.ColumnAAD("upstream_proxies.encrypted_password"))
	if err != nil {
		t.Fatal(err)
	}
	upstreamID = "abc1234567890def"
	if _, err := db.DB.ExecContext(ctx, `
		INSERT INTO upstream_proxies
			(id, source_api_key_id, host, port, username, encrypted_password, protocol,
			 display_name, country_code, city_name, last_seen_at)
		VALUES (?, ?, '1.2.3.4', 8080, 'upU', ?, 'http', 'US-Premium-01', 'US', '', datetime('now'))`,
		upstreamID, apiKeyID, encPwd); err != nil {
		t.Fatal(err)
	}

	username = "alice"
	if err := repo.InsertLocalUser(ctx, db.DB, username, "alicepw", ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateLocalUserMapping(ctx, db.DB, username, &upstreamID); err != nil {
		t.Fatal(err)
	}
	return apiKeyID, upstreamID, username
}

func TestHydrateBuildsResolvedUsers(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()

	_, upstreamID, username := seedRouting(t, db)

	core := routing.NewCore(db.DB, mustMK(t))
	if err := core.Hydrate(context.Background()); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}

	state := core.Snapshot()
	if state == nil {
		t.Fatal("Snapshot returned nil after Hydrate")
	}
	if len(state.Users) != 1 {
		t.Fatalf("Users len = %d want 1", len(state.Users))
	}
	u, ok := state.Users[username]
	if !ok {
		t.Fatalf("user %q missing", username)
	}
	if u.PasswordPlain != "alicepw" {
		t.Errorf("PasswordPlain = %q", u.PasswordPlain)
	}
	if u.UpstreamID != upstreamID {
		t.Errorf("UpstreamID = %q want %q", u.UpstreamID, upstreamID)
	}
	if u.Upstream == nil || u.Upstream.Host != "1.2.3.4" {
		t.Errorf("Upstream not resolved: %+v", u.Upstream)
	}
	if u.UpstreamPwd != "upstream-pw" {
		t.Errorf("UpstreamPwd not decrypted: %q", u.UpstreamPwd)
	}
	if u.Broken {
		t.Error("Broken should be false for a healthy mapping")
	}
	if u.CancelGroup == nil {
		t.Error("CancelGroup should be allocated")
	}
}

func TestHydrateMarksBrokenForMissingUpstream(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()
	ctx := context.Background()

	// Insert a user with no mapping at all.
	if err := repo.InsertLocalUser(ctx, db.DB, "lonely", "pw", ""); err != nil {
		t.Fatal(err)
	}
	core := routing.NewCore(db.DB, mustMK(t))
	if err := core.Hydrate(ctx); err != nil {
		t.Fatal(err)
	}
	u := core.Snapshot().Users["lonely"]
	if u == nil || !u.Broken {
		t.Fatalf("unmapped user should be Broken; got %+v", u)
	}
}

func TestSwapIsObservable(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()

	core := routing.NewCore(db.DB, mustMK(t))
	if err := core.Hydrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := core.Snapshot()

	// Build a synthetic next state and swap.
	next := &routing.RoutingState{Users: map[string]*routing.ResolvedUser{}, Version: first.Version + 1}
	core.Swap(next)

	got := core.Snapshot()
	if got.Version != first.Version+1 {
		t.Fatalf("Swap not observed: version still %d", got.Version)
	}
}

func TestCancelGroupCancelIsIdempotent(t *testing.T) {
	defer goleak.VerifyNone(t)
	cg := routing.NewCancelGroup()
	cg.Cancel()
	cg.Cancel() // must not panic
	select {
	case <-cg.Context().Done():
	default:
		t.Fatal("Context().Done() should fire after Cancel")
	}
}

func TestSnapshotIsRaceFree(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()

	core := routing.NewCore(db.DB, mustMK(t))
	if err := core.Hydrate(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 64 concurrent readers, 16 concurrent writers — must not race.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 64 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					_ = core.Snapshot()
				}
			}
		})
	}
	for range 16 {
		wg.Go(func() {
			for range 100 {
				select {
				case <-stop:
					return
				default:
					core.Swap(&routing.RoutingState{Users: map[string]*routing.ResolvedUser{}})
				}
			}
		})
	}
	// Let them grind for a bit then stop.
	stopAfter(t, stop, 50)
	wg.Wait()
}

// stopAfter signals stop after the given ms via a small goroutine.
// Kept tiny so the test stays fast.
func stopAfter(t *testing.T, stop chan struct{}, ms int) {
	t.Helper()
	timer := newTimer(ms)
	go func() {
		<-timer
		close(stop)
	}()
}

func insertTestUpstream(t *testing.T, db *store.DBHandle, mk []byte, apiKeyID int64, id, host string, port int, pwd, displayName string) {
	t.Helper()
	ctx := context.Background()
	encPwd, err := crypto.Encrypt(mk, []byte(pwd), crypto.ColumnAAD("upstream_proxies.encrypted_password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.ExecContext(ctx, `
		INSERT INTO upstream_proxies
			(id, source_api_key_id, host, port, username, encrypted_password, protocol,
			 display_name, country_code, city_name, last_seen_at)
		VALUES (?, ?, ?, ?, 'upU', ?, 'http', ?, 'US', '', datetime('now'))`,
		id, apiKeyID, host, port, encPwd, displayName); err != nil {
		t.Fatal(err)
	}
}

func assertNotCanceled(t *testing.T, cg *routing.CancelGroup, label string) {
	t.Helper()
	select {
	case <-cg.Context().Done():
		t.Errorf("%s CancelGroup should not be canceled", label)
	default:
	}
}

func assertCanceled(t *testing.T, cg *routing.CancelGroup, label string) {
	t.Helper()
	select {
	case <-cg.Context().Done():
	default:
		t.Errorf("%s CancelGroup should be canceled", label)
	}
}

func TestRebuildAfterSync(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()
	ctx := context.Background()
	mk := mustMK(t)

	apiKeyID, err := repo.InsertApiKey(ctx, db.DB, mk, "Premium", "sk_test")
	if err != nil {
		t.Fatal(err)
	}
	up1 := "up11111111111111"
	up2 := "up22222222222222"
	insertTestUpstream(t, db, mk, apiKeyID, up1, "1.1.1.1", 8080, "pw1", "US-01")
	insertTestUpstream(t, db, mk, apiKeyID, up2, "2.2.2.2", 8080, "pw2", "US-02")

	for _, u := range []struct {
		name string
		upID *string
	}{
		{"alice", &up1},
		{"bob", &up2},
		{"charlie", nil},
	} {
		if err := repo.InsertLocalUser(ctx, db.DB, u.name, u.name+"-pw", ""); err != nil {
			t.Fatal(err)
		}
		if u.upID != nil {
			if err := repo.UpdateLocalUserMapping(ctx, db.DB, u.name, u.upID); err != nil {
				t.Fatal(err)
			}
		}
	}

	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}
	before := core.Snapshot()
	aliceOldCG := before.Users["alice"].CancelGroup
	bobOldCG := before.Users["bob"].CancelGroup
	charlieOldCG := before.Users["charlie"].CancelGroup

	// Simulate committed sync: delete up1, update up2 host and display_name.
	if _, err := db.DB.ExecContext(ctx, `DELETE FROM upstream_proxies WHERE id = ?`, up1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.ExecContext(ctx, `UPDATE upstream_proxies SET host = '5.6.7.8', display_name = 'JP-02' WHERE id = ?`, up2); err != nil {
		t.Fatal(err)
	}

	type brokenEvent struct {
		user string
		upID string
	}
	var events []brokenEvent
	if err := core.RebuildAfterSync(ctx, func(username, oldUpstreamID string) {
		events = append(events, brokenEvent{user: username, upID: oldUpstreamID})
	}); err != nil {
		t.Fatalf("RebuildAfterSync: %v", err)
	}

	after := core.Snapshot()
	if after.Version != before.Version+1 {
		t.Fatalf("Version = %d want %d", after.Version, before.Version+1)
	}

	// Newly broken user: Broken=true, rotated CG, old CG canceled, callback fired.
	alice := after.Users["alice"]
	if !alice.Broken || alice.Upstream != nil {
		t.Fatalf("alice should be broken with nil Upstream; got %+v", alice)
	}
	if alice.CancelGroup == aliceOldCG {
		t.Error("alice CancelGroup should have rotated")
	}
	assertCanceled(t, aliceOldCG, "alice old")
	assertNotCanceled(t, alice.CancelGroup, "alice new")

	// Healthy user: stays healthy, updated upstream fields, CG preserved, not canceled.
	bob := after.Users["bob"]
	if bob.Broken || bob.Upstream == nil || bob.Upstream.Host != "5.6.7.8" {
		t.Fatalf("bob should remain healthy with updated host; got %+v", bob)
	}
	if bob.CancelGroup != bobOldCG {
		t.Error("bob CancelGroup should be preserved")
	}
	assertNotCanceled(t, bobOldCG, "bob")

	// Already-broken user: stays broken, CG preserved, not canceled.
	charlie := after.Users["charlie"]
	if !charlie.Broken {
		t.Fatalf("charlie should stay broken; got %+v", charlie)
	}
	if charlie.CancelGroup != charlieOldCG {
		t.Error("charlie CancelGroup should be preserved")
	}
	assertNotCanceled(t, charlieOldCG, "charlie")

	if len(events) != 1 || events[0] != (brokenEvent{user: "alice", upID: up1}) {
		t.Fatalf("events = %+v want [{alice %s}]", events, up1)
	}

	// ByDisplayName reflects deleted US-01 and renamed US-02 -> JP-02.
	if _, ok := after.ByDisplayName["US-01"]; ok {
		t.Error("deleted US-01 should not be in ByDisplayName")
	}
	if _, ok := after.ByDisplayName["US-02"]; ok {
		t.Error("renamed US-02 should not be in ByDisplayName")
	}
	jp, ok := after.ByDisplayName["JP-02"]
	if !ok || jp.Upstream.Host != "5.6.7.8" {
		t.Fatalf("JP-02 route missing or stale: %+v", jp)
	}

	// Second rebuild: alice is now already broken, so CG must not rotate again and no callback fires.
	aliceBrokenCG := alice.CancelGroup
	var secondEvents []brokenEvent
	if err := core.RebuildAfterSync(ctx, func(username, oldUpstreamID string) {
		secondEvents = append(secondEvents, brokenEvent{user: username, upID: oldUpstreamID})
	}); err != nil {
		t.Fatalf("second RebuildAfterSync: %v", err)
	}
	afterSecond := core.Snapshot()
	if afterSecond.Users["alice"].CancelGroup != aliceBrokenCG {
		t.Error("already-broken alice CancelGroup should not rotate on subsequent sync")
	}
	assertNotCanceled(t, aliceBrokenCG, "alice already-broken")
	if len(secondEvents) != 0 {
		t.Fatalf("expected no callbacks on second rebuild; got %+v", secondEvents)
	}
}

func TestRebuildAfterSyncNilCallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()
	ctx := context.Background()

	_, upstreamID, username := seedRouting(t, db)
	core := routing.NewCore(db.DB, mustMK(t))
	if err := core.Hydrate(ctx); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}
	oldCG := core.Snapshot().Users[username].CancelGroup

	if _, err := db.DB.ExecContext(ctx, `DELETE FROM upstream_proxies WHERE id = ?`, upstreamID); err != nil {
		t.Fatal(err)
	}
	if err := core.RebuildAfterSync(ctx, nil); err != nil {
		t.Fatalf("RebuildAfterSync(nil): %v", err)
	}

	u := core.Snapshot().Users[username]
	if !u.Broken {
		t.Fatal("user should be marked Broken")
	}
	if u.CancelGroup == oldCG {
		t.Error("CancelGroup should rotate even when callback is nil")
	}
	// Preserve existing guard: nil callback does not cancel old CancelGroup.
	assertNotCanceled(t, oldCG, "old (nil callback)")
}

func TestRebuildForUpstreamChangeRejectsEmptyID(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()
	ctx := context.Background()

	_, _, mappedUser := seedRouting(t, db)
	if err := repo.InsertLocalUser(ctx, db.DB, "unmapped", "pw", ""); err != nil {
		t.Fatal(err)
	}
	core := routing.NewCore(db.DB, mustMK(t))
	if err := core.Hydrate(ctx); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}
	before := core.Snapshot()
	mappedCG := before.Users[mappedUser].CancelGroup
	unmappedCG := before.Users["unmapped"].CancelGroup

	called := false
	err := core.RebuildForUpstreamChange(ctx, "", func(string, string) { called = true })
	if err == nil {
		t.Fatal("expected error for empty changedID")
	}
	if called {
		t.Error("callback must not be invoked on empty changedID")
	}
	after := core.Snapshot()
	if after.Version != before.Version {
		t.Errorf("Version changed on rejected rebuild: got %d want %d", after.Version, before.Version)
	}
	if after.Users[mappedUser].CancelGroup != mappedCG {
		t.Error("mapped user CancelGroup should not rotate")
	}
	if after.Users["unmapped"].CancelGroup != unmappedCG {
		t.Error("unmapped user CancelGroup should not rotate")
	}
	assertNotCanceled(t, mappedCG, "mapped")
	assertNotCanceled(t, unmappedCG, "unmapped")
}

func TestRebuildForUpstreamChangeEditAndDelete(t *testing.T) {
	defer goleak.VerifyNone(t)
	db := store.MustOpenInMemoryTest(t)
	defer db.Close()
	ctx := context.Background()
	mk := mustMK(t)

	apiKeyID, err := repo.InsertApiKey(ctx, db.DB, mk, "Manual", "sk_test")
	if err != nil {
		t.Fatal(err)
	}
	up1 := "up11111111111111"
	up2 := "up22222222222222"
	insertTestUpstream(t, db, mk, apiKeyID, up1, "1.1.1.1", 8080, "old-pw", "US-01")
	insertTestUpstream(t, db, mk, apiKeyID, up2, "2.2.2.2", 8080, "pw2", "EU-01")

	for _, u := range []struct {
		name string
		upID *string
	}{
		{"alice", &up1},
		{"bob", &up2},
		{"lonely", nil},
	} {
		if err := repo.InsertLocalUser(ctx, db.DB, u.name, u.name+"-pw", ""); err != nil {
			t.Fatal(err)
		}
		if u.upID != nil {
			if err := repo.UpdateLocalUserMapping(ctx, db.DB, u.name, u.upID); err != nil {
				t.Fatal(err)
			}
		}
	}

	core := routing.NewCore(db.DB, mk)
	if err := core.Hydrate(ctx); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}

	// 1. In-place edit of up1.
	beforeEdit := core.Snapshot()
	aliceCG1 := beforeEdit.Users["alice"].CancelGroup
	bobCG1 := beforeEdit.Users["bob"].CancelGroup
	lonelyCG1 := beforeEdit.Users["lonely"].CancelGroup

	newEncPwd, err := crypto.Encrypt(mk, []byte("new-pw"), crypto.ColumnAAD("upstream_proxies.encrypted_password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.ExecContext(ctx,
		`UPDATE upstream_proxies SET host = '9.9.9.9', port = 9090, encrypted_password = ?, display_name = 'US-01-Edited' WHERE id = ?`,
		newEncPwd, up1); err != nil {
		t.Fatal(err)
	}

	type changeEvent struct {
		user string
		upID string
	}
	var editEvents []changeEvent
	if err := core.RebuildForUpstreamChange(ctx, up1, func(username, oldUpstreamID string) {
		editEvents = append(editEvents, changeEvent{user: username, upID: oldUpstreamID})
	}); err != nil {
		t.Fatalf("RebuildForUpstreamChange(edit): %v", err)
	}

	afterEdit := core.Snapshot()
	if afterEdit.Version != beforeEdit.Version+1 {
		t.Fatalf("Version = %d want %d", afterEdit.Version, beforeEdit.Version+1)
	}
	alice := afterEdit.Users["alice"]
	if alice.Broken || alice.Upstream == nil || alice.Upstream.Host != "9.9.9.9" || alice.Upstream.Port != 9090 || alice.UpstreamPwd != "new-pw" {
		t.Fatalf("alice did not receive edited upstream: %+v", alice)
	}
	if alice.CancelGroup == aliceCG1 {
		t.Error("alice CancelGroup should rotate on in-place edit")
	}
	assertCanceled(t, aliceCG1, "alice old")
	assertNotCanceled(t, alice.CancelGroup, "alice new")

	if afterEdit.Users["bob"].CancelGroup != bobCG1 {
		t.Error("unaffected bob CancelGroup should not rotate")
	}
	assertNotCanceled(t, bobCG1, "bob")
	if afterEdit.Users["lonely"].CancelGroup != lonelyCG1 {
		t.Error("unaffected lonely CancelGroup should not rotate")
	}
	assertNotCanceled(t, lonelyCG1, "lonely")

	if len(editEvents) != 1 || editEvents[0] != (changeEvent{user: "alice", upID: up1}) {
		t.Fatalf("editEvents = %+v want [{alice %s}]", editEvents, up1)
	}
	if _, ok := afterEdit.ByDisplayName["US-01"]; ok {
		t.Error("old display name US-01 should be removed")
	}
	editedRoute, ok := afterEdit.ByDisplayName["US-01-Edited"]
	if !ok || editedRoute.Upstream.Host != "9.9.9.9" || editedRoute.UpstreamPwd != "new-pw" {
		t.Fatalf("US-01-Edited route missing or stale: %+v", editedRoute)
	}

	// 2. Delete up1.
	aliceCG2 := alice.CancelGroup
	if _, err := db.DB.ExecContext(ctx, `DELETE FROM upstream_proxies WHERE id = ?`, up1); err != nil {
		t.Fatal(err)
	}
	var delEvents []changeEvent
	if err := core.RebuildForUpstreamChange(ctx, up1, func(username, oldUpstreamID string) {
		delEvents = append(delEvents, changeEvent{user: username, upID: oldUpstreamID})
	}); err != nil {
		t.Fatalf("RebuildForUpstreamChange(delete): %v", err)
	}

	afterDel := core.Snapshot()
	aliceDel := afterDel.Users["alice"]
	if !aliceDel.Broken || aliceDel.Upstream != nil {
		t.Fatalf("alice should be Broken after upstream deletion; got %+v", aliceDel)
	}
	if aliceDel.CancelGroup == aliceCG2 {
		t.Error("alice CancelGroup should rotate on deletion")
	}
	assertCanceled(t, aliceCG2, "alice pre-delete")
	assertNotCanceled(t, aliceDel.CancelGroup, "alice post-delete")
	if afterDel.Users["bob"].CancelGroup != bobCG1 {
		t.Error("bob CancelGroup should remain untouched")
	}
	assertNotCanceled(t, bobCG1, "bob")
	if len(delEvents) != 1 || delEvents[0] != (changeEvent{user: "alice", upID: up1}) {
		t.Fatalf("delEvents = %+v want [{alice %s}]", delEvents, up1)
	}
	if _, ok := afterDel.ByDisplayName["US-01-Edited"]; ok {
		t.Error("deleted upstream display name should be removed")
	}

	// 3. Nil callback rotates affected user's CancelGroup without panicking or canceling old CG.
	if err := core.RebuildForUpstreamChange(ctx, up2, nil); err != nil {
		t.Fatalf("RebuildForUpstreamChange(nil): %v", err)
	}
	if core.Snapshot().Users["bob"].CancelGroup == bobCG1 {
		t.Error("bob CancelGroup should rotate even when callback is nil")
	}
	assertNotCanceled(t, bobCG1, "bob old (nil callback)")
}

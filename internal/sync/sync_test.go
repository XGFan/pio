package sync

import (
	"bytes"
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	stdsync "sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/store"
	"github.com/guofan/pio/internal/webshare"
)

// fakeFetcher returns canned data for ListProxies. Each test constructs one
// directly; the factory closure makes Service.SyncKey see the same fake
// regardless of which API-key plaintext it tries to dispatch on.
type fakeFetcher struct {
	proxies []webshare.Proxy
	err     error
	calls   int

	// replacement seams
	config       *webshare.Config
	replaceResp  *webshare.ReplaceResult
	replaceErr   error
	lastReplace  webshare.ReplaceRequest
	replaceCalls int
}

func (f *fakeFetcher) ListProxies(ctx context.Context) ([]webshare.Proxy, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.proxies, nil
}

func (f *fakeFetcher) GetConfig(ctx context.Context) (*webshare.Config, error) {
	if f.config == nil {
		return &webshare.Config{}, nil
	}
	return f.config, nil
}

func (f *fakeFetcher) Replace(ctx context.Context, req webshare.ReplaceRequest) (*webshare.ReplaceResult, error) {
	f.replaceCalls++
	f.lastReplace = req
	if f.replaceErr != nil {
		return nil, f.replaceErr
	}
	if f.replaceResp != nil {
		return f.replaceResp, nil
	}
	return &webshare.ReplaceResult{State: "completed", DryRun: req.DryRun, ProxiesRemoved: 1, ProxiesAdded: 1}, nil
}

type fixture struct {
	t         *testing.T
	db        *sql.DB
	masterKey []byte
	keyID     int64
	fetcher   *fakeFetcher
	svc       *Service
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	db, err := store.OpenInMemory(ctx)
	if err != nil {
		t.Fatalf("OpenInMemory: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	mk := make([]byte, crypto.MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 1)
	}

	id, err := repo.InsertApiKey(ctx, db, mk, "US Premium", "sk_live_test_123")
	if err != nil {
		t.Fatalf("InsertApiKey: %v", err)
	}

	fake := &fakeFetcher{}
	svc := NewService(db, mk, func(apiKey string) Fetcher {
		// Sanity check that the decrypted key is what we put in.
		if apiKey != "sk_live_test_123" {
			t.Errorf("factory got wrong API key %q", apiKey)
		}
		return fake
	})

	return &fixture{t: t, db: db, masterKey: mk, keyID: id, fetcher: fake, svc: svc}
}

func mkProxy(host string, port int, user, pw, cc string) webshare.Proxy {
	return webshare.Proxy{
		ProxyAddress: host, Port: port, Username: user, Password: pw, CountryCode: cc,
	}
}

func TestStableIDIsDeterministic(t *testing.T) {
	got := StableID("1.1.1.1", 1080, "u")
	want := func() string {
		h := sha1.Sum([]byte("1.1.1.1:1080:u"))
		return hex.EncodeToString(h[:])[:16]
	}()
	if got != want {
		t.Fatalf("StableID = %q want %q", got, want)
	}
}

func TestFirstSyncInsertsAllUpstreams(t *testing.T) {
	fx := newFixture(t)
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p1", "US"),
		mkProxy("2.2.2.2", 1080, "u2", "p2", "US"),
		mkProxy("3.3.3.3", 1080, "u3", "p3", "DE"),
	}
	if err := fx.svc.SyncKey(context.Background(), fx.keyID); err != nil {
		t.Fatalf("SyncKey: %v", err)
	}

	rows := dumpUpstreams(t, fx.db, fx.keyID)
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}

	// Verify country_code persisted and encrypted_password decrypts back.
	for _, r := range rows {
		if r.countryCode != "US" && r.countryCode != "DE" {
			t.Errorf("%s: unexpected country %q", r.id, r.countryCode)
		}
		pw, err := crypto.Decrypt(fx.masterKey, r.encryptedPassword, crypto.ColumnAAD(upstreamPasswordAAD))
		if err != nil {
			t.Errorf("%s: decrypt password: %v", r.id, err)
		}
		if !strings.HasPrefix(string(pw), "p") {
			t.Errorf("%s: password round-trip failed: %q", r.id, pw)
		}
	}

	// ApiKey.LastSyncedAt set, LastSyncError cleared.
	keys, err := repo.ListApiKeys(context.Background(), fx.db)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].LastSyncedAt == nil {
		t.Fatalf("LastSyncedAt not set: %+v", keys)
	}
	if keys[0].LastSyncError != "" {
		t.Errorf("LastSyncError = %q want empty", keys[0].LastSyncError)
	}
}

func TestSyncIsIdempotent(t *testing.T) {
	fx := newFixture(t)
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p1", "US"),
		mkProxy("2.2.2.2", 1080, "u2", "p2", "US"),
	}
	ctx := context.Background()
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}
	before := contentHashIgnoringTimes(t, fx.db, fx.keyID, fx.masterKey)
	beforeCount := rowCount(t, fx.db, fx.keyID)

	// Second sync, same fetch result.
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}
	after := contentHashIgnoringTimes(t, fx.db, fx.keyID, fx.masterKey)
	afterCount := rowCount(t, fx.db, fx.keyID)

	if beforeCount != afterCount {
		t.Fatalf("row count drifted: %d -> %d", beforeCount, afterCount)
	}
	if before != after {
		t.Fatalf("content (excluding timestamps) drifted across re-sync\nbefore=%s\nafter =%s", before, after)
	}
}

func TestSyncDeletesAbsentUpstreams(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p1", "US"),
		mkProxy("2.2.2.2", 1080, "u2", "p2", "US"),
	}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}

	// Drop the second proxy from the next fetch.
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p1", "US"),
	}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}

	// The rotated-out proxy is deleted, not kept as a dead row.
	rows := dumpUpstreams(t, fx.db, fx.keyID)
	if len(rows) != 1 {
		t.Fatalf("expected 1 row (the surviving proxy), got %d", len(rows))
	}
	if rows[0].host != "1.1.1.1" {
		t.Errorf("wrong surviving proxy: host=%q want 1.1.1.1", rows[0].host)
	}
}

// TestSyncDeleteUnmapsLocalUser pins the documented side-effect: when a synced
// proxy a local user is mapped to gets rotated out and deleted, the FK
// (ON DELETE SET NULL) clears that user's mapping rather than the delete
// failing or leaving a dangling reference.
func TestSyncDeleteUnmapsLocalUser(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p1", "US"),
		mkProxy("2.2.2.2", 1080, "u2", "p2", "US"),
	}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}

	dropID := StableID("2.2.2.2", 1080, "u2")
	if err := repo.InsertLocalUser(ctx, fx.db, "alice", "pw", ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateLocalUserMapping(ctx, fx.db, "alice", &dropID); err != nil {
		t.Fatal(err)
	}

	// Drop the mapped proxy from the next fetch → it gets deleted.
	fx.fetcher.proxies = []webshare.Proxy{mkProxy("1.1.1.1", 1080, "u1", "p1", "US")}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}

	u, err := repo.GetLocalUser(ctx, fx.db, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if u.UpstreamProxyID != nil {
		t.Errorf("expected mapping cleared (NULL) after upstream deleted, got %q", *u.UpstreamProxyID)
	}
}

func TestReplaceByIP_BuildsIPAddressTarget(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()

	res, err := fx.svc.ReplaceByIP(ctx, fx.keyID, "82.22.69.206",
		webshare.ReplaceWith{Type: "country", CountryCode: "JP"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if fx.fetcher.replaceCalls != 1 {
		t.Fatalf("Replace called %d times, want 1", fx.fetcher.replaceCalls)
	}
	req := fx.fetcher.lastReplace
	if req.ToReplace.Type != "ip_address" || len(req.ToReplace.IPAddresses) != 1 || req.ToReplace.IPAddresses[0] != "82.22.69.206" {
		t.Errorf("to_replace = %+v, want ip_address [82.22.69.206]", req.ToReplace)
	}
	if len(req.ReplaceWith) != 1 || req.ReplaceWith[0].CountryCode != "JP" {
		t.Errorf("replace_with = %+v, want country JP", req.ReplaceWith)
	}
	if !req.DryRun {
		t.Error("dry_run should propagate")
	}
	if res == nil || res.ProxiesAdded != 1 {
		t.Errorf("result = %+v", res)
	}
}

func TestWebshareConfig_ReturnsFetcherConfig(t *testing.T) {
	fx := newFixture(t)
	fx.fetcher.config = &webshare.Config{
		AvailableCountries: map[string]int{"JP": 757},
		AvailableASNs:      []webshare.ASN{{Number: 3356, Name: "Level3", Available: 1510}},
	}
	cfg, err := fx.svc.WebshareConfig(context.Background(), fx.keyID)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AvailableCountries["JP"] != 757 || len(cfg.AvailableASNs) != 1 {
		t.Errorf("config not passed through: %+v", cfg)
	}
}

func TestDisplayNameSequence(t *testing.T) {
	fx := newFixture(t)
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p", "US"),
		mkProxy("2.2.2.2", 1080, "u2", "p", "US"),
		mkProxy("3.3.3.3", 1080, "u3", "p", "DE"),
		mkProxy("4.4.4.4", 1080, "u4", "p", "DE"),
		mkProxy("5.5.5.5", 1080, "u5", "p", "DE"),
	}
	if err := fx.svc.SyncKey(context.Background(), fx.keyID); err != nil {
		t.Fatal(err)
	}
	names := map[string][]string{}
	for _, r := range dumpUpstreams(t, fx.db, fx.keyID) {
		names[r.countryCode] = append(names[r.countryCode], r.displayName)
	}
	for _, ns := range names {
		sort.Strings(ns)
	}

	// Label "US Premium" sanitizes to "USPremium".
	wantUS := []string{"USPremium-US-01", "USPremium-US-02"}
	wantDE := []string{"USPremium-DE-01", "USPremium-DE-02", "USPremium-DE-03"}
	if !equalSorted(names["US"], wantUS) {
		t.Errorf("US names = %v want %v", names["US"], wantUS)
	}
	if !equalSorted(names["DE"], wantDE) {
		t.Errorf("DE names = %v want %v", names["DE"], wantDE)
	}
}

// TestReplaceReusesDisplayNameSlot pins the behaviour a replace relies on: when
// a proxy drops out of a sync and another in the same country takes its place,
// the newcomer reclaims the freed seq slot instead of climbing — so a client
// routing by the display name (universal-password / subscription #name) is
// undisturbed.
func TestReplaceReusesDisplayNameSlot(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p", "US"),
		mkProxy("2.2.2.2", 1080, "u2", "p", "US"),
	}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}

	byHost := func() map[string]string {
		out := map[string]string{}
		for _, r := range dumpUpstreams(t, fx.db, fx.keyID) {
			out[r.host] = r.displayName
		}
		return out
	}
	before := byHost()
	if before["1.1.1.1"] != "USPremium-US-01" || before["2.2.2.2"] != "USPremium-US-02" {
		t.Fatalf("unexpected initial names: %v", before)
	}

	// Replace 1.1.1.1 (US-01) with a new US proxy 9.9.9.9: it disappears from
	// the response and the newcomer appears. 2.2.2.2 stays.
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("2.2.2.2", 1080, "u2", "p", "US"),
		mkProxy("9.9.9.9", 1080, "u9", "p", "US"),
	}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}

	after := byHost()
	if _, gone := after["1.1.1.1"]; gone {
		t.Fatalf("replaced proxy should be deleted, still present: %v", after)
	}
	// The newcomer reclaims slot 01 (vacated by 1.1.1.1), not a fresh 03.
	if after["9.9.9.9"] != "USPremium-US-01" {
		t.Errorf("replacement should reuse freed slot USPremium-US-01, got %q", after["9.9.9.9"])
	}
	// The untouched survivor keeps its own slot.
	if after["2.2.2.2"] != "USPremium-US-02" {
		t.Errorf("survivor name should be stable USPremium-US-02, got %q", after["2.2.2.2"])
	}
}

func TestRenamedDisplayNamePreservedAcrossSync(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p", "US"),
	}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}

	// Simulate UI rename via direct UPDATE (the REST endpoint lands in Phase 5).
	id := StableID("1.1.1.1", 1080, "u1")
	if _, err := fx.db.ExecContext(ctx,
		`UPDATE upstream_proxies SET display_name = ? WHERE id = ?`, "MyHomeServer", id,
	); err != nil {
		t.Fatal(err)
	}

	// Re-sync; the rename must stick.
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := fx.db.QueryRow(`SELECT display_name FROM upstream_proxies WHERE id = ?`, id).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "MyHomeServer" {
		t.Fatalf("renamed display_name lost: got %q", got)
	}
}

func TestSyncRecordsErrorOnFetchFailure(t *testing.T) {
	fx := newFixture(t)
	fx.fetcher.err = errors.New("network down")

	err := fx.svc.SyncKey(context.Background(), fx.keyID)
	if err == nil {
		t.Fatal("expected error from SyncKey")
	}

	keys, err := repo.ListApiKeys(context.Background(), fx.db)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !strings.Contains(keys[0].LastSyncError, "network down") {
		t.Fatalf("LastSyncError not recorded: %+v", keys)
	}
	if keys[0].LastSyncedAt != nil {
		t.Errorf("LastSyncedAt should be untouched on failure, got %v", keys[0].LastSyncedAt)
	}
}

func TestSanitizeLabel(t *testing.T) {
	tests := []struct{ in, out string }{
		{"US Premium", "USPremium"},
		{"prod-2025", "prod-2025"},
		{"!@#$%^", "key"},
		{"123456789012345", "123456789012"},
		{"a b c d e f g h", "abcdefgh"},
	}
	for _, tc := range tests {
		if got := sanitizeLabel(tc.in); got != tc.out {
			t.Errorf("sanitizeLabel(%q) = %q want %q", tc.in, got, tc.out)
		}
	}
}

func TestParseDisplayName(t *testing.T) {
	cc, lab, seq, ok := parseDisplayName("Premium-US-03")
	if !ok || cc != "US" || lab != "Premium" || seq != 3 {
		t.Fatalf("parse mismatch: cc=%q lab=%q seq=%d ok=%v", cc, lab, seq, ok)
	}
	// Three-digit seq must round-trip correctly so a fleet of 100+ proxies
	// in one country doesn't break the auto-form regex.
	cc, lab, seq, ok = parseDisplayName("Basic-DE-123")
	if !ok || cc != "DE" || lab != "Basic" || seq != 123 {
		t.Fatalf("three-digit seq parse mismatch: cc=%q lab=%q seq=%d ok=%v", cc, lab, seq, ok)
	}
	if _, _, _, ok := parseDisplayName("MyCustomName"); ok {
		t.Fatal("renamed name should not parse")
	}
	if _, _, _, ok := parseDisplayName("premium-us-03"); ok {
		t.Fatal("lowercase country must not parse")
	}
	// Legacy form (CC first) must NOT parse as new-canonical, but SHOULD
	// parse via parseLegacyDisplayName so sync can migrate it.
	if _, _, _, ok := parseDisplayName("US-Premium-03"); ok {
		t.Fatal("legacy form must not match canonical regex")
	}
	cc, lab, seq, ok = parseLegacyDisplayName("US-Premium-03")
	if !ok || cc != "US" || lab != "Premium" || seq != 3 {
		t.Fatalf("legacy parse mismatch: cc=%q lab=%q seq=%d ok=%v", cc, lab, seq, ok)
	}
}

// Verify that an existing row with the old "{CC}-{label}-{NN}" name is
// rewritten to the new "{label}-{CC}-{NN}" form on the next sync, while a
// user-renamed row is left alone.
func TestLegacyDisplayNameMigratedOnSync(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()
	fx.fetcher.proxies = []webshare.Proxy{
		mkProxy("1.1.1.1", 1080, "u1", "p", "US"),
		mkProxy("2.2.2.2", 1080, "u2", "p", "DE"),
	}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}
	// Force the two stored rows back into legacy format.
	idUS := StableID("1.1.1.1", 1080, "u1")
	idDE := StableID("2.2.2.2", 1080, "u2")
	if _, err := fx.db.ExecContext(ctx,
		`UPDATE upstream_proxies SET display_name = ? WHERE id = ?`, "US-USPremium-01", idUS,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.db.ExecContext(ctx,
		`UPDATE upstream_proxies SET display_name = ?  WHERE id = ?`, "MyRenamedNode", idDE,
	); err != nil {
		t.Fatal(err)
	}

	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatal(err)
	}

	var got string
	if err := fx.db.QueryRow(`SELECT display_name FROM upstream_proxies WHERE id = ?`, idUS).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "USPremium-US-01" {
		t.Fatalf("legacy display_name not migrated: got %q want USPremium-US-01", got)
	}
	if err := fx.db.QueryRow(`SELECT display_name FROM upstream_proxies WHERE id = ?`, idDE).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "MyRenamedNode" {
		t.Fatalf("user-renamed name lost: got %q", got)
	}
}

func TestDiffFilteredSyncPreservesCiphertextAndAppliesChanges(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()

	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(5 * time.Minute)
	t3 := t1.Add(10 * time.Minute)
	now := t1
	fx.svc.now = func() time.Time { return now }

	pUnchanged := webshare.Proxy{ProxyAddress: "1.1.1.1", Port: 1080, Username: "u1", Password: "p1", CountryCode: "US", CityName: "New York"}
	pPwdChange := webshare.Proxy{ProxyAddress: "2.2.2.2", Port: 1080, Username: "u2", Password: "p2", CountryCode: "US", CityName: "Dallas"}
	pLocChange := webshare.Proxy{ProxyAddress: "3.3.3.3", Port: 1080, Username: "u3", Password: "p3", CountryCode: "DE", CityName: "Berlin"}
	pLegacy := webshare.Proxy{ProxyAddress: "4.4.4.4", Port: 1080, Username: "u4", Password: "p4", CountryCode: "JP", CityName: "Tokyo"}
	pRotatedOut := webshare.Proxy{ProxyAddress: "5.5.5.5", Port: 1080, Username: "u5", Password: "p5", CountryCode: "GB", CityName: "London"}

	fx.fetcher.proxies = []webshare.Proxy{pUnchanged, pPwdChange, pLocChange, pLegacy, pRotatedOut}
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatalf("initial SyncKey: %v", err)
	}

	// Insert a manual proxy row with a distinct timestamp to verify source='webshare' guards.
	manualEnc, err := crypto.Encrypt(fx.masterKey, []byte("manual-pw"), crypto.ColumnAAD(upstreamPasswordAAD))
	if err != nil {
		t.Fatal(err)
	}
	manualTime := t1.Add(-time.Hour)
	if _, err := fx.db.ExecContext(ctx, `
		INSERT INTO upstream_proxies
			(id, source, source_api_key_id, manual_name, host, port, username, encrypted_password,
			 protocol, display_name, country_code, city_name, last_seen_at)
		VALUES ('manual-1', 'manual', NULL, 'MyManual', '9.9.9.9', 1080, 'mu', ?, 'http', 'MyManual', 'US', '', ?)
	`, manualEnc, manualTime); err != nil {
		t.Fatalf("insert manual row: %v", err)
	}

	// Force pLegacy into legacy display name format.
	idUnchanged := StableID(pUnchanged.ProxyAddress, pUnchanged.Port, pUnchanged.Username)
	idPwdChange := StableID(pPwdChange.ProxyAddress, pPwdChange.Port, pPwdChange.Username)
	idLocChange := StableID(pLocChange.ProxyAddress, pLocChange.Port, pLocChange.Username)
	idLegacy := StableID(pLegacy.ProxyAddress, pLegacy.Port, pLegacy.Username)
	idRotatedOut := StableID(pRotatedOut.ProxyAddress, pRotatedOut.Port, pRotatedOut.Username)

	if _, err := fx.db.ExecContext(ctx,
		`UPDATE upstream_proxies SET display_name = ? WHERE id = ?`, "JP-USPremium-01", idLegacy,
	); err != nil {
		t.Fatal(err)
	}

	snapshot := func() map[string]struct {
		encPwd      []byte
		countryCode string
		cityName    string
		displayName string
		lastSeenAt  time.Time
	} {
		rows, err := fx.db.QueryContext(ctx,
			`SELECT id, encrypted_password, country_code, city_name, display_name, last_seen_at
			   FROM upstream_proxies WHERE source_api_key_id = ?`, fx.keyID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		m := make(map[string]struct {
			encPwd      []byte
			countryCode string
			cityName    string
			displayName string
			lastSeenAt  time.Time
		})
		for rows.Next() {
			var id string
			var v struct {
				encPwd      []byte
				countryCode string
				cityName    string
				displayName string
				lastSeenAt  time.Time
			}
			if err := rows.Scan(&id, &v.encPwd, &v.countryCode, &v.cityName, &v.displayName, &v.lastSeenAt); err != nil {
				t.Fatal(err)
			}
			m[id] = v
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return m
	}

	before := snapshot()

	// Sync 2 (t2): unchanged payloads except pLegacy has legacy display_name to migrate.
	now = t2
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatalf("second SyncKey: %v", err)
	}
	afterT2 := snapshot()
	for id, bRow := range before {
		aRow, ok := afterT2[id]
		if !ok {
			t.Fatalf("row %s missing after unchanged sync", id)
		}
		if !aRow.lastSeenAt.Equal(t2) {
			t.Errorf("row %s last_seen_at = %v, want %v", id, aRow.lastSeenAt, t2)
		}
		// Unchanged passwords must NOT be re-encrypted (ciphertext blob stays identical).
		if !bytes.Equal(aRow.encPwd, bRow.encPwd) {
			t.Errorf("row %s encrypted_password was re-encrypted despite unchanged password", id)
		}
	}
	if afterT2[idLegacy].displayName != "USPremium-JP-01" {
		t.Errorf("legacy display_name = %q, want USPremium-JP-01", afterT2[idLegacy].displayName)
	}

	// Sync 3 (t3): password change on pPwdChange, city+country change on pLocChange,
	// pRotatedOut removed, pUnchanged & pLegacy untouched.
	pPwdChange.Password = "p2-rotated"
	pLocChange.CountryCode = "NL"
	pLocChange.CityName = "Amsterdam"
	fx.fetcher.proxies = []webshare.Proxy{pUnchanged, pPwdChange, pLocChange, pLegacy}
	now = t3
	if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
		t.Fatalf("third SyncKey: %v", err)
	}
	afterT3 := snapshot()

	if _, exists := afterT3[idRotatedOut]; exists {
		t.Fatalf("rotated-out row %s should have been deleted", idRotatedOut)
	}
	if len(afterT3) != 4 {
		t.Fatalf("got %d rows after rotation, want 4", len(afterT3))
	}
	// Unchanged row preserved ciphertext and updated last_seen_at.
	if !bytes.Equal(afterT3[idUnchanged].encPwd, before[idUnchanged].encPwd) {
		t.Errorf("unchanged row encrypted_password changed on sync 3")
	}
	if !afterT3[idUnchanged].lastSeenAt.Equal(t3) {
		t.Errorf("unchanged row last_seen_at = %v, want %v", afterT3[idUnchanged].lastSeenAt, t3)
	}
	// Password-changed row re-encrypted with new plaintext.
	if bytes.Equal(afterT3[idPwdChange].encPwd, before[idPwdChange].encPwd) {
		t.Errorf("password-changed row kept old ciphertext")
	}
	gotPwd, err := crypto.Decrypt(fx.masterKey, afterT3[idPwdChange].encPwd, crypto.ColumnAAD(upstreamPasswordAAD))
	if err != nil || string(gotPwd) != "p2-rotated" {
		t.Errorf("decrypted changed password = (%q, %v), want (%q, nil)", gotPwd, err, "p2-rotated")
	}
	// Location-changed row updated city/country without re-encrypting unchanged password.
	if afterT3[idLocChange].countryCode != "NL" || afterT3[idLocChange].cityName != "Amsterdam" {
		t.Errorf("location not updated: cc=%q city=%q", afterT3[idLocChange].countryCode, afterT3[idLocChange].cityName)
	}
	if !bytes.Equal(afterT3[idLocChange].encPwd, before[idLocChange].encPwd) {
		t.Errorf("location-only update re-encrypted unchanged password")
	}
	// Manual row must remain untouched.
	var gotManualTime time.Time
	if err := fx.db.QueryRowContext(ctx, `SELECT last_seen_at FROM upstream_proxies WHERE id = 'manual-1'`).Scan(&gotManualTime); err != nil {
		t.Fatalf("manual row missing or unreadable: %v", err)
	}
	if !gotManualTime.Equal(manualTime) {
		t.Errorf("manual row last_seen_at mutated: got %v, want %v", gotManualTime, manualTime)
	}
}

func TestSyncKeysConcurrentAndFailureIsolated(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	mk := make([]byte, crypto.MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 1)
	}

	// Subtest 1: 4 active keys x 3 pages x 30ms/page should finish in ~single-key time (~90ms),
	// well under sequential time (360ms).
	t.Run("4 keys sync concurrently", func(t *testing.T) {
		const numKeys = 4
		const numPages = 3
		const pageDelay = 30 * time.Millisecond

		keyIDs := make([]int64, numKeys)
		for k := range numKeys {
			id, err := repo.InsertApiKey(ctx, db, mk, fmt.Sprintf("Key%d", k), fmt.Sprintf("sk_conc_%d", k))
			if err != nil {
				t.Fatalf("InsertApiKey %d: %v", k, err)
			}
			keyIDs[k] = id
		}

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(pageDelay)
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "Token ")
			pageIdx := 0
			if q := r.URL.Query().Get("page"); q != "" {
				_, _ = fmt.Sscanf(q, "%d", &pageIdx)
			}
			var next *string
			if pageIdx+1 < numPages {
				u := fmt.Sprintf("%s/api/v2/proxy/list/?page=%d", srv.URL, pageIdx+1)
				next = &u
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"next": next,
				"results": []webshare.Proxy{{
					ProxyAddress: fmt.Sprintf("10.0.%d.%d", pageIdx+1, len(token)),
					Port:         1080 + pageIdx,
					Username:     fmt.Sprintf("%s_p%d", token, pageIdx),
					Password:     "pw",
					CountryCode:  "US",
				}},
			})
		}))
		t.Cleanup(srv.Close)

		svc := NewService(db, mk, func(apiKey string) Fetcher {
			return webshare.NewForTest(apiKey, srv.Client(), srv.URL)
		})

		start := time.Now()
		errs := svc.SyncKeys(ctx, keyIDs, DefaultSyncConcurrency)
		elapsed := time.Since(start)
		if len(errs) != 0 {
			t.Fatalf("SyncKeys errors: %v", errs)
		}
		// Sequential minimum would be 4 * 3 * 30ms = 360ms. Concurrent should be ~90-150ms.
		if elapsed >= 280*time.Millisecond {
			t.Fatalf("4-key sync took %v, expected concurrent execution < 280ms", elapsed)
		}
		for _, id := range keyIDs {
			if n := rowCount(t, db, id); n != numPages {
				t.Errorf("key %d rowCount = %d, want %d", id, n, numPages)
			}
		}
	})

	// Subtest 2: One failing key with slow retry backoff does not block healthy keys.
	t.Run("failing key does not block healthy keys", func(t *testing.T) {
		db2, err := store.Open(ctx, filepath.Join(t.TempDir(), "isolated.db"))
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		t.Cleanup(func() { _ = db2.Close() })

		badID, err := repo.InsertApiKey(ctx, db2, mk, "BadKey", "sk_bad")
		if err != nil {
			t.Fatal(err)
		}
		goodIDs := make([]int64, 3)
		for i := range goodIDs {
			id, err := repo.InsertApiKey(ctx, db2, mk, fmt.Sprintf("Good%d", i), fmt.Sprintf("sk_good_%d", i))
			if err != nil {
				t.Fatal(err)
			}
			goodIDs[i] = id
		}

		var goodDoneCount atomic.Int32
		allGoodDone := make(chan struct{})
		badRelease := make(chan struct{})

		svc := NewService(db2, mk, func(apiKey string) Fetcher {
			if apiKey == "sk_bad" {
				return &slowFailFetcher{
					waitCh: badRelease,
					err:    errors.New("503 upstream timeout after retries"),
				}
			}
			return &callbackFetcher{
				proxies: []webshare.Proxy{mkProxy("1.1.1.1", 1080, apiKey, "pw", "US")},
				onDone: func() {
					if goodDoneCount.Add(1) == int32(len(goodIDs)) {
						close(allGoodDone)
					}
				},
			}
		})

		allIDs := append([]int64{badID}, goodIDs...)
		doneCh := make(chan map[int64]error, 1)
		go func() {
			doneCh <- svc.SyncKeys(ctx, allIDs, DefaultSyncConcurrency)
		}()

		// All 3 healthy keys must complete while the bad key is still stalled in backoff.
		select {
		case <-allGoodDone:
		case <-time.After(2 * time.Second):
			close(badRelease)
			t.Fatal("healthy keys were blocked by failing key")
		}

		// Now let the failing key finish its simulated retry backoff.
		close(badRelease)
		errs := <-doneCh
		if len(errs) != 1 || errs[badID] == nil {
			t.Fatalf("SyncKeys errs = %v, want only badID=%d error", errs, badID)
		}

		keys, err := repo.ListApiKeys(ctx, db2)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if k.ID == badID {
				if k.LastSyncedAt != nil {
					t.Errorf("bad key LastSyncedAt should be nil, got %v", k.LastSyncedAt)
				}
				if !strings.Contains(k.LastSyncError, "503 upstream timeout") {
					t.Errorf("bad key LastSyncError = %q, want error recorded", k.LastSyncError)
				}
			} else {
				if k.LastSyncedAt == nil {
					t.Errorf("healthy key %d LastSyncedAt is nil", k.ID)
				}
				if k.LastSyncError != "" {
					t.Errorf("healthy key %d LastSyncError = %q, want empty", k.ID, k.LastSyncError)
				}
			}
		}
	})
}

func TestSyncKeyPerKeyMutexSerializesSameKey(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	fx.svc.newFetcher = func(string) Fetcher {
		return &trackingFetcher{
			inFlight:    &inFlight,
			maxInFlight: &maxInFlight,
			delay:       40 * time.Millisecond,
			proxies:     []webshare.Proxy{mkProxy("1.1.1.1", 1080, "u1", "p1", "US")},
		}
	}

	var wg stdsync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fx.svc.SyncKey(ctx, fx.keyID); err != nil {
				t.Errorf("SyncKey: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent SyncKey calls for same keyID = %d, want 1", got)
	}
}

type slowFailFetcher struct {
	waitCh <-chan struct{}
	err    error
}

func (f *slowFailFetcher) ListProxies(ctx context.Context) ([]webshare.Proxy, error) {
	select {
	case <-f.waitCh:
		return nil, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (f *slowFailFetcher) GetConfig(context.Context) (*webshare.Config, error) {
	return &webshare.Config{}, nil
}
func (f *slowFailFetcher) Replace(context.Context, webshare.ReplaceRequest) (*webshare.ReplaceResult, error) {
	return &webshare.ReplaceResult{}, nil
}

type callbackFetcher struct {
	proxies []webshare.Proxy
	onDone  func()
}

func (f *callbackFetcher) ListProxies(ctx context.Context) ([]webshare.Proxy, error) {
	if f.onDone != nil {
		defer f.onDone()
	}
	return f.proxies, nil
}
func (f *callbackFetcher) GetConfig(context.Context) (*webshare.Config, error) {
	return &webshare.Config{}, nil
}
func (f *callbackFetcher) Replace(context.Context, webshare.ReplaceRequest) (*webshare.ReplaceResult, error) {
	return &webshare.ReplaceResult{}, nil
}

type trackingFetcher struct {
	inFlight    *atomic.Int32
	maxInFlight *atomic.Int32
	delay       time.Duration
	proxies     []webshare.Proxy
}

func (f *trackingFetcher) ListProxies(ctx context.Context) ([]webshare.Proxy, error) {
	cur := f.inFlight.Add(1)
	for {
		prev := f.maxInFlight.Load()
		if cur <= prev || f.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer f.inFlight.Add(-1)
	time.Sleep(f.delay)
	return f.proxies, nil
}
func (f *trackingFetcher) GetConfig(context.Context) (*webshare.Config, error) {
	return &webshare.Config{}, nil
}
func (f *trackingFetcher) Replace(context.Context, webshare.ReplaceRequest) (*webshare.ReplaceResult, error) {
	return &webshare.ReplaceResult{}, nil
}

// --- test helpers ---

type upstreamRow struct {
	id, displayName, countryCode string
	host                         string
	port                         int
	username                     string
	encryptedPassword            []byte
}

func dumpUpstreams(t *testing.T, db *sql.DB, keyID int64) []upstreamRow {
	t.Helper()
	rows, err := db.Query(
		`SELECT id, display_name, country_code, host, port, username, encrypted_password
		   FROM upstream_proxies WHERE source_api_key_id = ?
		  ORDER BY id`, keyID,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []upstreamRow
	for rows.Next() {
		var r upstreamRow
		if err := rows.Scan(&r.id, &r.displayName, &r.countryCode, &r.host, &r.port, &r.username, &r.encryptedPassword); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func rowCount(t *testing.T, db *sql.DB, keyID int64) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM upstream_proxies WHERE source_api_key_id = ?`, keyID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// contentHashIgnoringTimes returns a stable digest of every row's
// observable state, so we can check that two syncs of the same fetch
// produced the same content even though last_seen_at and the per-row
// AES-GCM nonce change on every encrypt.
//
// "Idempotent" here means "same plaintext-equivalent state visible to a
// reader", NOT "no UPDATE issued at all" — the sync UPDATE intentionally
// rewrites encrypted_password with a fresh nonce, which is harmless. To
// detect real content drift, the helper decrypts the password column
// instead of comparing ciphertext lengths.
func contentHashIgnoringTimes(t *testing.T, db *sql.DB, keyID int64, masterKey []byte) string {
	t.Helper()
	rows := dumpUpstreams(t, db, keyID)
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		pw, err := crypto.Decrypt(masterKey, r.encryptedPassword, crypto.ColumnAAD(upstreamPasswordAAD))
		if err != nil {
			t.Fatalf("decrypt %s: %v", r.id, err)
		}
		parts = append(parts, fmt.Sprintf("%s|%s|%s|%s|%d|%s|pw=%s",
			r.id, r.displayName, r.countryCode, r.host, r.port, r.username, pw,
		))
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

func equalSorted(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

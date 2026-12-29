package repo_test

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/store"
)

func explainQueryPlan(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan query plan: %v", err)
		}
		lines = append(lines, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("query plan rows: %v", err)
	}
	return strings.Join(lines, "\n")
}

func TestListUpstreamsPage_QueryPlan(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)

	// Cursor page: must SEARCH using the composite ordering index with no temp B-tree sort.
	cursorPlan := explainQueryPlan(t, db.DB, `
		SELECT id, source, source_api_key_id, manual_name, host, port, username,
		       protocol, display_name, country_code, city_name,
		       recently_failing, recent_failure_count, recent_failure_since, last_seen_at,
		       last_latency_ms, last_latency_at, udp_supported, bind_supported
		  FROM upstream_proxies
		 WHERE (source, country_code, display_name, id) > (?, ?, ?, ?)
		 ORDER BY source ASC, country_code ASC, display_name ASC, id ASC
		 LIMIT ?`,
		"webshare", "US", "US-01", "id-001", 51,
	)
	if !strings.Contains(cursorPlan, "SEARCH upstream_proxies USING INDEX idx_upstream_proxies_order") {
		t.Fatalf("cursor query plan did not use idx_upstream_proxies_order:\n%s", cursorPlan)
	}
	if strings.Contains(cursorPlan, "USE TEMP B-TREE FOR ORDER BY") {
		t.Fatalf("cursor query plan used temp B-tree sort:\n%s", cursorPlan)
	}

	// First page (no WHERE): must walk idx_upstream_proxies_order without temp B-tree sort.
	firstPagePlan := explainQueryPlan(t, db.DB, `
		SELECT id, source, source_api_key_id, manual_name, host, port, username,
		       protocol, display_name, country_code, city_name,
		       recently_failing, recent_failure_count, recent_failure_since, last_seen_at,
		       last_latency_ms, last_latency_at, udp_supported, bind_supported
		  FROM upstream_proxies
		 ORDER BY source ASC, country_code ASC, display_name ASC, id ASC
		 LIMIT ?`,
		51,
	)
	if !strings.Contains(firstPagePlan, "USING INDEX idx_upstream_proxies_order") {
		t.Fatalf("first-page query plan did not use idx_upstream_proxies_order:\n%s", firstPagePlan)
	}
	if strings.Contains(firstPagePlan, "USE TEMP B-TREE FOR ORDER BY") {
		t.Fatalf("first-page query plan used temp B-tree sort:\n%s", firstPagePlan)
	}
}

func TestListUserRulesByUsername_QueryPlan(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)

	plan := explainQueryPlan(t, db.DB,
		`SELECT username, domain, upstream_proxy_id FROM user_rules WHERE username = ? ORDER BY domain`,
		"alice",
	)
	if !strings.Contains(plan, "SEARCH user_rules USING INDEX sqlite_autoindex_user_rules_1 (username=?)") {
		t.Fatalf("user_rules query plan did not use primary key index:\n%s", plan)
	}
	if strings.Contains(plan, "USE TEMP B-TREE FOR ORDER BY") {
		t.Fatalf("user_rules query plan used temp B-tree sort:\n%s", plan)
	}
}

func TestListUpstreamsPage_OrderingTieBreakingAndEdgeCases(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	ctx := context.Background()

	// Empty table returns empty slice and hasMore=false.
	items, hasMore, err := repo.ListUpstreamsPage(ctx, db.DB, nil, 10)
	if err != nil {
		t.Fatalf("empty ListUpstreamsPage: %v", err)
	}
	if len(items) != 0 || hasMore {
		t.Fatalf("empty table: got len=%d hasMore=%v, want 0 false", len(items), hasMore)
	}

	// Non-positive limits return safely with no error.
	for _, lim := range []int{0, -1, -100} {
		items, hasMore, err := repo.ListUpstreamsPage(ctx, db.DB, nil, lim)
		if err != nil {
			t.Fatalf("limit=%d error: %v", lim, err)
		}
		if len(items) != 0 || hasMore {
			t.Fatalf("limit=%d: got len=%d hasMore=%v, want 0 false", lim, len(items), hasMore)
		}
	}

	// Seed default, manual, and webshare rows including identical
	// (source, country_code, display_name) tuples to verify ID tie-breaking.
	if err := repo.EnsureDefaultUpstream(ctx, db.DB); err != nil {
		t.Fatal(err)
	}
	mk := mustKey(t)
	manualID, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "z-manual", Host: "10.0.0.1", Port: 8080, Protocol: repo.ProtocolHTTP,
		Username: "u", Password: "secret-password",
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	if _, err := db.DB.ExecContext(ctx,
		`INSERT INTO api_keys (id, label, encrypted_key, added_at) VALUES (1, 'k1', ?, ?)`,
		[]byte("enc-key"), now,
	); err != nil {
		t.Fatal(err)
	}
	webshareRows := []struct {
		id, country, display string
	}{
		{"ws-c", "US", "US-Shared"},
		{"ws-a", "US", "US-Shared"},
		{"ws-b", "US", "US-Shared"},
		{"ws-de", "DE", "DE-01"},
	}
	for _, r := range webshareRows {
		if _, err := db.DB.ExecContext(ctx, `
			INSERT INTO upstream_proxies
				(id, source, source_api_key_id, manual_name, host, port, username,
				 encrypted_password, protocol, display_name, country_code, city_name, last_seen_at)
			VALUES (?, 'webshare', 1, '', '1.2.3.4', 8080, 'u', ?, 'http', ?, ?, 'City', ?)`,
			r.id, []byte("secret-ciphertext-blob"), r.display, r.country, now,
		); err != nil {
			t.Fatal(err)
		}
	}

	wantOrder := []string{
		repo.DefaultUpstreamID,
		manualID,
		"ws-de",
		"ws-a",
		"ws-b",
		"ws-c",
	}

	// Walk with page size 2 (exact multiple of 6 rows, splitting the US-Shared tie group across pages).
	var gotIDs []string
	var cur *repo.UpstreamCursor
	pages := 0
	for {
		page, more, err := repo.ListUpstreamsPage(ctx, db.DB, cur, 2)
		if err != nil {
			t.Fatalf("page %d: %v", pages, err)
		}
		pages++
		for _, u := range page {
			if u.EncryptedPassword != nil {
				t.Fatalf("upstream %s returned non-nil EncryptedPassword", u.ID)
			}
			gotIDs = append(gotIDs, u.ID)
		}
		if !more {
			break
		}
		last := page[len(page)-1]
		cur = &repo.UpstreamCursor{
			Source:      last.Source,
			CountryCode: last.CountryCode,
			DisplayName: last.DisplayName,
			ID:          last.ID,
		}
	}
	if pages != 3 {
		t.Fatalf("pages = %d, want 3 (exact multiple should not require empty trailing page)", pages)
	}
	if !slices.Equal(gotIDs, wantOrder) {
		t.Fatalf("got order %v, want %v", gotIDs, wantOrder)
	}

	// Cursor at or past the last item returns empty page with hasMore=false.
	pastEnd := &repo.UpstreamCursor{
		Source:      "webshare",
		CountryCode: "US",
		DisplayName: "US-Shared",
		ID:          "ws-c",
	}
	tail, more, err := repo.ListUpstreamsPage(ctx, db.DB, pastEnd, 2)
	if err != nil {
		t.Fatalf("past-end query: %v", err)
	}
	if len(tail) != 0 || more {
		t.Fatalf("past-end: got len=%d hasMore=%v, want 0 false", len(tail), more)
	}
}

func TestListUserRulesByUsername_IsolationAndEmpty(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	ctx := context.Background()
	if err := repo.EnsureDefaultUpstream(ctx, db.DB); err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"alice", "bob", "charlie"} {
		if err := repo.InsertLocalUser(ctx, db.DB, user, "pw", ""); err != nil {
			t.Fatal(err)
		}
	}
	defID := repo.DefaultUpstreamID
	if err := repo.ReplaceUserRules(ctx, db.DB, "alice", []model.UserRule{
		{Domain: "z.example.com", UpstreamProxyID: &defID},
		{Domain: "a.example.com", UpstreamProxyID: nil}, // broken rule
		{Domain: "m.example.com", UpstreamProxyID: &defID},
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplaceUserRules(ctx, db.DB, "bob", []model.UserRule{
		{Domain: "bob.example.com", UpstreamProxyID: &defID},
	}); err != nil {
		t.Fatal(err)
	}

	aliceRules, err := repo.ListUserRulesByUsername(ctx, db.DB, "alice")
	if err != nil {
		t.Fatalf("ListUserRulesByUsername(alice): %v", err)
	}
	if len(aliceRules) != 3 {
		t.Fatalf("alice rules len = %d, want 3", len(aliceRules))
	}
	wantDomains := []string{"a.example.com", "m.example.com", "z.example.com"}
	for i, want := range wantDomains {
		if aliceRules[i].Username != "alice" || aliceRules[i].Domain != want {
			t.Fatalf("aliceRules[%d] = %+v, want username=alice domain=%s", i, aliceRules[i], want)
		}
	}
	if aliceRules[0].UpstreamProxyID != nil {
		t.Fatalf("broken rule should preserve nil UpstreamProxyID, got %v", *aliceRules[0].UpstreamProxyID)
	}
	if aliceRules[1].UpstreamProxyID == nil || *aliceRules[1].UpstreamProxyID != defID {
		t.Fatalf("aliceRules[1] UpstreamProxyID = %v, want %q", aliceRules[1].UpstreamProxyID, defID)
	}

	// User with zero rules returns empty slice and nil error.
	charlieRules, err := repo.ListUserRulesByUsername(ctx, db.DB, "charlie")
	if err != nil {
		t.Fatalf("ListUserRulesByUsername(charlie): %v", err)
	}
	if len(charlieRules) != 0 {
		t.Fatalf("charlie rules len = %d, want 0", len(charlieRules))
	}
}

func seedBenchmarkUpstreams(b *testing.B, count int) *sql.DB {
	b.Helper()
	ctx := context.Background()
	db, err := store.OpenInMemory(ctx)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })

	now := time.Now().UTC()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO api_keys (id, label, encrypted_key, added_at) VALUES (1, 'bench', ?, ?)`,
		[]byte("enc-key"), now,
	); err != nil {
		b.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO upstream_proxies
			(id, source, source_api_key_id, manual_name, host, port, username,
			 encrypted_password, protocol, display_name, country_code, city_name, last_seen_at)
		VALUES (?, 'webshare', 1, '', '10.0.0.1', 8080, 'u', ?, 'http', ?, ?, 'City', ?)`)
	if err != nil {
		b.Fatal(err)
	}
	countries := []string{"US", "DE", "JP", "GB", "SG", "FR", "NL", "CA"}
	encBlob := make([]byte, 64)
	for i := range count {
		cc := countries[i%len(countries)]
		if _, err := stmt.ExecContext(ctx,
			fmt.Sprintf("up-%06d", i),
			encBlob,
			fmt.Sprintf("%s-%04d", cc, i/2), // intentional duplicate display_names
			cc,
			now,
		); err != nil {
			b.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		b.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	return db
}

func benchWalkUpstreamsPage(b *testing.B, total, pageSize int) {
	db := seedBenchmarkUpstreams(b, total)
	ctx := context.Background()
	b.ResetTimer()
	for b.Loop() {
		var cur *repo.UpstreamCursor
		seen := 0
		for {
			items, hasMore, err := repo.ListUpstreamsPage(ctx, db, cur, pageSize)
			if err != nil {
				b.Fatal(err)
			}
			seen += len(items)
			if !hasMore {
				break
			}
			last := items[len(items)-1]
			cur = &repo.UpstreamCursor{
				Source:      last.Source,
				CountryCode: last.CountryCode,
				DisplayName: last.DisplayName,
				ID:          last.ID,
			}
		}
		if seen != total {
			b.Fatalf("seen=%d want %d", seen, total)
		}
	}
}

func benchWalkUpstreamsFullScan(b *testing.B, total, pageSize int) {
	db := seedBenchmarkUpstreams(b, total)
	ctx := context.Background()
	cmpKey := func(a, b repo.UpstreamCursor) int {
		if c := cmp.Compare(a.Source, b.Source); c != 0 {
			return c
		}
		if c := cmp.Compare(a.CountryCode, b.CountryCode); c != 0 {
			return c
		}
		if c := cmp.Compare(a.DisplayName, b.DisplayName); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	}
	b.ResetTimer()
	for b.Loop() {
		var after *repo.UpstreamCursor
		seen := 0
		for {
			rows, err := repo.ListUpstreams(ctx, db)
			if err != nil {
				b.Fatal(err)
			}
			slices.SortFunc(rows, func(a, b model.UpstreamProxy) int {
				return cmpKey(
					repo.UpstreamCursor{a.Source, a.CountryCode, a.DisplayName, a.ID},
					repo.UpstreamCursor{b.Source, b.CountryCode, b.DisplayName, b.ID},
				)
			})
			page := make([]model.UpstreamProxy, 0, pageSize)
			hasMore := false
			for _, r := range rows {
				k := repo.UpstreamCursor{r.Source, r.CountryCode, r.DisplayName, r.ID}
				if after != nil && cmpKey(k, *after) <= 0 {
					continue
				}
				if len(page) == pageSize {
					hasMore = true
					break
				}
				page = append(page, r)
			}
			seen += len(page)
			if !hasMore {
				break
			}
			last := page[len(page)-1]
			after = &repo.UpstreamCursor{last.Source, last.CountryCode, last.DisplayName, last.ID}
		}
		if seen != total {
			b.Fatalf("seen=%d want %d", seen, total)
		}
	}
}

func BenchmarkListUpstreamsPage_500(b *testing.B)      { benchWalkUpstreamsPage(b, 500, 50) }
func BenchmarkListUpstreamsFullScan_500(b *testing.B)  { benchWalkUpstreamsFullScan(b, 500, 50) }
func BenchmarkListUpstreamsPage_2000(b *testing.B)     { benchWalkUpstreamsPage(b, 2000, 50) }
func BenchmarkListUpstreamsFullScan_2000(b *testing.B) { benchWalkUpstreamsFullScan(b, 2000, 50) }

func seedBenchmarkUserRules(b *testing.B, users, rulesPerUser int) (*sql.DB, []string) {
	b.Helper()
	ctx := context.Background()
	db, err := store.OpenInMemory(ctx)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	if err := repo.EnsureDefaultUpstream(ctx, db); err != nil {
		b.Fatal(err)
	}
	now := time.Now().UTC()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	userStmt, err := tx.PrepareContext(ctx,
		`INSERT INTO local_users (username, password_plain, upstream_proxy_id, broken, notes, order_index, created_at, updated_at)
		 VALUES (?, 'pw', ?, 0, '', ?, ?, ?)`)
	if err != nil {
		b.Fatal(err)
	}
	ruleStmt, err := tx.PrepareContext(ctx,
		`INSERT INTO user_rules (username, domain, upstream_proxy_id) VALUES (?, ?, ?)`)
	if err != nil {
		b.Fatal(err)
	}
	names := make([]string, users)
	for i := range users {
		u := fmt.Sprintf("user-%03d", i)
		names[i] = u
		if _, err := userStmt.ExecContext(ctx, u, repo.DefaultUpstreamID, i, now, now); err != nil {
			b.Fatal(err)
		}
		for j := range rulesPerUser {
			if _, err := ruleStmt.ExecContext(ctx, u, fmt.Sprintf("d%03d.example.com", j), repo.DefaultUpstreamID); err != nil {
				b.Fatal(err)
			}
		}
	}
	_ = userStmt.Close()
	_ = ruleStmt.Close()
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	return db, names
}

func BenchmarkListUserRulesByUsername_100x50(b *testing.B) {
	db, names := seedBenchmarkUserRules(b, 100, 50)
	ctx := context.Background()
	b.ResetTimer()
	for b.Loop() {
		for i := range 200 {
			rules, err := repo.ListUserRulesByUsername(ctx, db, names[i%len(names)])
			if err != nil {
				b.Fatal(err)
			}
			if len(rules) != 50 {
				b.Fatalf("len=%d want 50", len(rules))
			}
		}
	}
}

func BenchmarkListUserRulesFullScan_100x50(b *testing.B) {
	db, names := seedBenchmarkUserRules(b, 100, 50)
	ctx := context.Background()
	b.ResetTimer()
	for b.Loop() {
		for i := range 200 {
			all, err := repo.ListUserRules(ctx, db)
			if err != nil {
				b.Fatal(err)
			}
			if len(all[names[i%len(names)]]) != 50 {
				b.Fatalf("len=%d want 50", len(all[names[i%len(names)]]))
			}
		}
	}
}

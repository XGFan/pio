package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/store"
	"github.com/guofan/pio/internal/webshare"
)

func makeBenchProxies(n int) []webshare.Proxy {
	out := make([]webshare.Proxy, n)
	countries := []string{"US", "DE", "JP", "GB", "FR"}
	cities := []string{"New York", "Frankfurt", "Tokyo", "London", "Paris"}
	for i := range n {
		out[i] = webshare.Proxy{
			ProxyAddress: fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff),
			Port:         10000 + (i % 50000),
			Username:     fmt.Sprintf("user_%04d", i),
			Password:     fmt.Sprintf("pass_%04d_secret", i),
			CountryCode:  countries[i%len(countries)],
			CityName:     cities[i%len(cities)],
		}
	}
	return out
}

// BenchmarkSyncKeyUnchangedWAL benchmarks unchanged SyncKey on WAL-mode SQLite
// for N=100, N=500, and N=2000 proxies.
func BenchmarkSyncKeyUnchangedWAL(b *testing.B) {
	for _, n := range []int{100, 500, 2000} {
		b.Run(fmt.Sprintf("N=%d", n), func(b *testing.B) {
			ctx := context.Background()
			dbPath := filepath.Join(b.TempDir(), "bench.db")
			db, err := store.Open(ctx, dbPath)
			if err != nil {
				b.Fatalf("store.Open: %v", err)
			}
			b.Cleanup(func() { _ = db.Close() })

			mk := make([]byte, crypto.MasterKeySize)
			for i := range mk {
				mk[i] = byte(i + 1)
			}
			keyID, err := repo.InsertApiKey(ctx, db, mk, "BenchKey", "sk_bench")
			if err != nil {
				b.Fatalf("InsertApiKey: %v", err)
			}

			proxies := makeBenchProxies(n)
			fake := &fakeFetcher{proxies: proxies}
			svc := NewService(db, mk, func(string) Fetcher { return fake })

			// Seed initial rows.
			if err := svc.SyncKey(ctx, keyID); err != nil {
				b.Fatalf("seed SyncKey: %v", err)
			}

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := svc.SyncKey(ctx, keyID); err != nil {
					b.Fatalf("SyncKey: %v", err)
				}
			}
		})
	}
}

// BenchmarkSyncKeys4x5Pages benchmarks syncing 4 keys x 5 pages at 30ms/page
// against an httptest.Server on WAL-mode SQLite.
func BenchmarkSyncKeys4x5Pages(b *testing.B) {
	ctx := context.Background()
	dbPath := filepath.Join(b.TempDir(), "bench4k.db")
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		b.Fatalf("store.Open: %v", err)
	}
	b.Cleanup(func() { _ = db.Close() })

	mk := make([]byte, crypto.MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 1)
	}

	const numKeys = 4
	const numPages = 5
	const perPage = 100
	const pageDelay = 30 * time.Millisecond

	keyIDs := make([]int64, numKeys)
	pagesByToken := make(map[string][][]webshare.Proxy, numKeys)
	for k := range numKeys {
		token := fmt.Sprintf("sk_bench_%d", k)
		id, err := repo.InsertApiKey(ctx, db, mk, fmt.Sprintf("Key%d", k), token)
		if err != nil {
			b.Fatalf("InsertApiKey %d: %v", k, err)
		}
		keyIDs[k] = id
		pages := make([][]webshare.Proxy, numPages)
		for p := range numPages {
			rows := make([]webshare.Proxy, perPage)
			for i := range perPage {
				idx := p*perPage + i
				rows[i] = webshare.Proxy{
					ProxyAddress: fmt.Sprintf("10.%d.%d.%d", k+1, (idx>>8)&0xff, idx&0xff),
					Port:         10000 + idx,
					Username:     fmt.Sprintf("k%d_u%d", k, idx),
					Password:     fmt.Sprintf("k%d_p%d", k, idx),
					CountryCode:  "US",
					CityName:     "New York",
				}
			}
			pages[p] = rows
		}
		pagesByToken["Token "+token] = pages
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(pageDelay)
		pages := pagesByToken[r.Header.Get("Authorization")]
		pageIdx := 0
		if q := r.URL.Query().Get("page"); q != "" {
			_, _ = fmt.Sscanf(q, "%d", &pageIdx)
		}
		var next *string
		if pageIdx+1 < len(pages) {
			u := fmt.Sprintf("%s/api/v2/proxy/list/?page=%d", srv.URL, pageIdx+1)
			next = &u
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"next":    next,
			"results": pages[pageIdx],
		})
	}))
	b.Cleanup(srv.Close)

	svc := NewService(db, mk, func(apiKey string) Fetcher {
		return webshare.NewForTest(apiKey, srv.Client(), srv.URL)
	})

	// Seed initial state.
	if errs := svc.SyncKeys(ctx, keyIDs, DefaultSyncConcurrency); len(errs) != 0 {
		b.Fatalf("seed SyncKeys: %v", errs)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if errs := svc.SyncKeys(ctx, keyIDs, DefaultSyncConcurrency); len(errs) != 0 {
			b.Fatalf("SyncKeys: %v", errs)
		}
	}
}

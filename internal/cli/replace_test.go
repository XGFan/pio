package cli

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guofan/pio/internal/api"
	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/store"
	syncpkg "github.com/guofan/pio/internal/sync"
	"github.com/guofan/pio/internal/webshare"
	"github.com/guofan/pio/internal/ws"
)

type replaceTestFetcher struct {
	proxies    []webshare.Proxy
	listCalls  atomic.Int32
	onFirstEnd func()
}

func (f *replaceTestFetcher) ListProxies(ctx context.Context) ([]webshare.Proxy, error) {
	n := f.listCalls.Add(1)
	if n == 1 && f.onFirstEnd != nil {
		// Cancel caller ctx shortly after attempt 0 finishes so the handler
		// enters the 1-second timer wait on attempt 1.
		defer f.onFirstEnd()
	}
	return f.proxies, nil
}

func (f *replaceTestFetcher) GetConfig(ctx context.Context) (*webshare.Config, error) {
	return &webshare.Config{}, nil
}

func (f *replaceTestFetcher) Replace(ctx context.Context, req webshare.ReplaceRequest) (*webshare.ReplaceResult, error) {
	return &webshare.ReplaceResult{
		State:          "pending",
		DryRun:         req.DryRun,
		ProxiesRemoved: 1,
		ProxiesAdded:   1,
	}, nil
}

func TestReplaceUpstreamCancelsPromptlyDuringPollWait(t *testing.T) {
	baseCtx := context.Background()
	db, err := store.OpenInMemory(baseCtx)
	if err != nil {
		t.Fatalf("OpenInMemory: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	mk := make([]byte, crypto.MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 1)
	}

	keyID, err := repo.InsertApiKey(baseCtx, db, mk, "Primary", "sk_replace_test")
	if err != nil {
		t.Fatalf("InsertApiKey: %v", err)
	}

	oldProxy := webshare.Proxy{
		ProxyAddress: "1.2.3.4",
		Port:         1080,
		Username:     "u1",
		Password:     "p1",
		CountryCode:  "US",
	}
	fetcher := &replaceTestFetcher{proxies: []webshare.Proxy{oldProxy}}
	syncSvc := syncpkg.NewService(db, mk, func(string) syncpkg.Fetcher { return fetcher })

	// Seed the upstream row via an initial sync.
	if err := syncSvc.SyncKey(baseCtx, keyID); err != nil {
		t.Fatalf("seed SyncKey: %v", err)
	}
	fetcher.listCalls.Store(0)

	core := routing.NewCore(db, mk)
	if err := core.Hydrate(baseCtx); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}
	reg := registry.New()
	hub := ws.NewHub(slog.Default())
	t.Cleanup(hub.Close)

	var stderr bytes.Buffer
	// Use the real 1-second poll interval so a regression back to time.Sleep
	// would noticeably stall for >= 1s.
	handler := newReplaceUpstreamHandler(db, core, reg, hub, syncSvc, &stderr, time.Second)

	reqCtx, cancel := context.WithCancel(baseCtx)
	defer cancel()
	fetcher.onFirstEnd = func() {
		// Cancel after 30ms so the handler is parked inside the 1s poll timer.
		time.AfterFunc(30*time.Millisecond, cancel)
	}

	upstreamID := syncpkg.StableID(oldProxy.ProxyAddress, oldProxy.Port, oldProxy.Username)
	start := time.Now()
	_, err = handler(reqCtx, upstreamID, api.ReplaceUpstreamInput{
		ReplaceWith: "country",
		CountryCode: "JP",
		DryRun:      false,
	})
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ReplaceUpstream err = %v, want context.Canceled", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("ReplaceUpstream took %v after cancel, want < 500ms (must not sleep full 1s)", elapsed)
	}
	if got := fetcher.listCalls.Load(); got != 1 {
		t.Fatalf("ListProxies called %d times, want 1 (remaining attempts must not run)", got)
	}
}

package repo_test

import (
	"context"
	"errors"
	"testing"

	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/store"
)

func TestManualProxyCapabilities(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()
	yes := true

	// http/https cannot carry UDP or BIND, so declaring either is rejected.
	_, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "h", Host: "1.2.3.4", Port: 80, Protocol: repo.ProtocolHTTP, UDPSupported: &yes,
	})
	if !errors.Is(err, repo.ErrInvalidManualProxy) {
		t.Fatalf("http + udp: err = %v, want ErrInvalidManualProxy", err)
	}

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "s", Host: "1.2.3.4", Port: 1080, Protocol: repo.ProtocolSOCKS5,
		UDPSupported: &yes, BindSupported: &yes,
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func() (udp, bind bool) {
		t.Helper()
		u, err := repo.GetUpstream(ctx, db.DB, id)
		if err != nil {
			t.Fatal(err)
		}
		return u.UDPSupported, u.BindSupported
	}
	if udp, bind := get(); !udp || !bind {
		t.Fatalf("after insert udp=%v bind=%v, want both true", udp, bind)
	}

	// Omitted flags (clients that predate them, e.g. the macOS app) keep the
	// stored values rather than clearing them.
	if err := repo.UpdateManualProxy(ctx, db.DB, mk, id, repo.ManualProxyInput{
		Name: "s", Host: "5.6.7.8", Port: 1080, Protocol: repo.ProtocolSOCKS5,
	}); err != nil {
		t.Fatal(err)
	}
	if udp, bind := get(); !udp || !bind {
		t.Fatalf("after update without flags udp=%v bind=%v, want both kept true", udp, bind)
	}

	// Switching to http drops capabilities the new protocol cannot have.
	if err := repo.UpdateManualProxy(ctx, db.DB, mk, id, repo.ManualProxyInput{
		Name: "s", Host: "5.6.7.8", Port: 8080, Protocol: repo.ProtocolHTTP,
	}); err != nil {
		t.Fatal(err)
	}
	if udp, bind := get(); udp || bind {
		t.Fatalf("after switch to http udp=%v bind=%v, want both false", udp, bind)
	}
}

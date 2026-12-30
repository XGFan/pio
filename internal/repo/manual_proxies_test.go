package repo_test

import (
	"context"
	"errors"
	"testing"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/store"
)

func mustKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, crypto.MasterKeySize)
	for i := range k {
		k[i] = byte(i + 7)
	}
	return k
}

func TestInsertManualProxy_Success(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "home-vpn", Host: "1.2.3.4", Port: 1080, Protocol: repo.ProtocolSOCKS5,
		Username: "alice", Password: "s3cret",
	})
	if err != nil {
		t.Fatalf("InsertManualProxy: %v", err)
	}
	if len(id) != 16 {
		t.Errorf("manual id = %q, want 16-char hex", id)
	}

	got, err := repo.GetUpstream(ctx, db.DB, id)
	if err != nil {
		t.Fatalf("GetUpstream: %v", err)
	}
	if got.Source != repo.SourceManual {
		t.Errorf("source = %q, want %q", got.Source, repo.SourceManual)
	}
	if got.SourceApiKeyID != nil {
		t.Errorf("source_api_key_id should be nil for manual, got %v", *got.SourceApiKeyID)
	}
	if got.ManualName != "home-vpn" {
		t.Errorf("manual_name = %q", got.ManualName)
	}
	if got.Protocol != repo.ProtocolSOCKS5 {
		t.Errorf("protocol = %q", got.Protocol)
	}
	if got.DisplayName != "home-vpn" {
		t.Errorf("display_name = %q, want display=manual_name", got.DisplayName)
	}

	// Password should decrypt through ListAllResolvedUpstreams.
	all, err := repo.ListAllResolvedUpstreams(ctx, db.DB, mk)
	if err != nil {
		t.Fatalf("ListAllResolvedUpstreams: %v", err)
	}
	row, ok := all[id]
	if !ok {
		t.Fatalf("manual proxy missing from resolved map")
	}
	if row.Password != "s3cret" {
		t.Errorf("decrypted password = %q want s3cret", row.Password)
	}
}

func TestInsertManualProxy_DuplicateName(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	in := repo.ManualProxyInput{
		Name: "dup", Host: "1.1.1.1", Port: 80, Protocol: repo.ProtocolHTTP,
	}
	if _, err := repo.InsertManualProxy(ctx, db.DB, mk, in); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	_, err := repo.InsertManualProxy(ctx, db.DB, mk, in)
	if !errors.Is(err, repo.ErrManualNameInUse) {
		t.Fatalf("expected ErrManualNameInUse, got %v", err)
	}
}

func TestInsertManualProxy_NoAuthHasEmptyCiphertext(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "no-auth", Host: "10.0.0.1", Port: 3128, Protocol: repo.ProtocolHTTP,
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	all, err := repo.ListAllResolvedUpstreams(ctx, db.DB, mk)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	row := all[id]
	if row.Password != "" {
		t.Errorf("expected empty password for no-auth manual proxy, got %q", row.Password)
	}
}

func TestInsertManualProxy_InvalidInput(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	cases := []repo.ManualProxyInput{
		{Name: "", Host: "h", Port: 80, Protocol: "http"},
		{Name: "n", Host: "", Port: 80, Protocol: "http"},
		{Name: "n", Host: "h", Port: 0, Protocol: "http"},
		{Name: "n", Host: "h", Port: 80, Protocol: "ftp"},
		// Password without username → malformed Basic / SOCKS5 ULEN=0.
		{Name: "n", Host: "h", Port: 80, Protocol: "http", Password: "pw"},
	}
	for _, in := range cases {
		_, err := repo.InsertManualProxy(ctx, db.DB, mk, in)
		if !errors.Is(err, repo.ErrInvalidManualProxy) {
			t.Errorf("input %+v: expected ErrInvalidManualProxy, got %v", in, err)
		}
	}
}

func TestUpdateManualProxy_PasswordWithoutUsername(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()
	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "u", Host: "h", Port: 80, Protocol: repo.ProtocolHTTP,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = repo.UpdateManualProxy(ctx, db.DB, mk, id, repo.ManualProxyInput{
		Name: "u", Host: "h", Port: 80, Protocol: repo.ProtocolHTTP,
		Username: "", Password: "pwOnly",
	})
	if !errors.Is(err, repo.ErrInvalidManualProxy) {
		t.Fatalf("expected ErrInvalidManualProxy, got %v", err)
	}
}

func TestUpdateManualProxy_RenameAndKeepPassword(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "before", Host: "h", Port: 80, Protocol: repo.ProtocolSOCKS5,
		Username: "u", Password: "p",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Metadata-only edits (name, username, capability flags) with an empty
	// password must preserve the existing ciphertext when host/port/protocol
	// are unchanged.
	yes := true
	if err := repo.UpdateManualProxy(ctx, db.DB, mk, id, repo.ManualProxyInput{
		Name: "after", Host: "h", Port: 80, Protocol: repo.ProtocolSOCKS5,
		Username: "u2", Password: "", UDPSupported: &yes, BindSupported: &yes,
	}); err != nil {
		t.Fatalf("update: %v", err)
	}

	all, err := repo.ListAllResolvedUpstreams(ctx, db.DB, mk)
	if err != nil {
		t.Fatal(err)
	}
	row := all[id]
	if row.ManualName != "after" || row.Host != "h" || row.Port != 80 ||
		row.Protocol != repo.ProtocolSOCKS5 || row.Username != "u2" ||
		!row.UDPSupported || !row.BindSupported {
		t.Errorf("update fields not applied: %+v", row.UpstreamProxy)
	}
	if row.Password != "p" {
		t.Errorf("password should be preserved, got %q", row.Password)
	}
}

func TestUpdateManualProxy_EndpointChangeRequiresPassword(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "auth-proxy", Host: "10.0.0.1", Port: 8080, Protocol: repo.ProtocolHTTP,
		Username: "alice", Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		label string
		in    repo.ManualProxyInput
	}{
		{
			label: "host change",
			in: repo.ManualProxyInput{
				Name: "auth-proxy", Host: "10.0.0.2", Port: 8080, Protocol: repo.ProtocolHTTP,
				Username: "alice", Password: "",
			},
		},
		{
			label: "port change",
			in: repo.ManualProxyInput{
				Name: "auth-proxy", Host: "10.0.0.1", Port: 9090, Protocol: repo.ProtocolHTTP,
				Username: "alice", Password: "",
			},
		},
		{
			label: "protocol change",
			in: repo.ManualProxyInput{
				Name: "auth-proxy", Host: "10.0.0.1", Port: 8080, Protocol: repo.ProtocolHTTPS,
				Username: "alice", Password: "",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			err := repo.UpdateManualProxy(ctx, db.DB, mk, id, tc.in)
			if !errors.Is(err, repo.ErrInvalidManualProxy) {
				t.Fatalf("%s: expected ErrInvalidManualProxy, got %v", tc.label, err)
			}
			// Row must remain untouched after rejection.
			cur, err := repo.GetUpstream(ctx, db.DB, id)
			if err != nil {
				t.Fatal(err)
			}
			if cur.Host != "10.0.0.1" || cur.Port != 8080 || cur.Protocol != repo.ProtocolHTTP {
				t.Fatalf("%s: row mutated on rejected edit: %+v", tc.label, cur)
			}
		})
	}

	// Supplying the password allows the endpoint change and updates the secret.
	if err := repo.UpdateManualProxy(ctx, db.DB, mk, id, repo.ManualProxyInput{
		Name: "auth-proxy", Host: "10.0.0.2", Port: 9090, Protocol: repo.ProtocolHTTPS,
		Username: "alice", Password: "new-secret",
	}); err != nil {
		t.Fatalf("endpoint change with password: %v", err)
	}
	all, err := repo.ListAllResolvedUpstreams(ctx, db.DB, mk)
	if err != nil {
		t.Fatal(err)
	}
	if got := all[id]; got.Host != "10.0.0.2" || got.Port != 9090 || got.Protocol != repo.ProtocolHTTPS || got.Password != "new-secret" {
		t.Fatalf("updated row mismatch: %+v", got)
	}
}

func TestUpdateManualProxy_EndpointChangeAllowedWithoutStoredPassword(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "no-pass", Host: "10.0.0.1", Port: 8080, Protocol: repo.ProtocolHTTP,
		Username: "user-only", Password: "",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := repo.UpdateManualProxy(ctx, db.DB, mk, id, repo.ManualProxyInput{
		Name: "no-pass", Host: "10.0.0.2", Port: 9090, Protocol: repo.ProtocolSOCKS5,
		Username: "user-only", Password: "",
	}); err != nil {
		t.Fatalf("endpoint change without stored password should succeed: %v", err)
	}
	all, err := repo.ListAllResolvedUpstreams(ctx, db.DB, mk)
	if err != nil {
		t.Fatal(err)
	}
	if got := all[id]; got.Host != "10.0.0.2" || got.Port != 9090 || got.Protocol != repo.ProtocolSOCKS5 || got.Password != "" {
		t.Fatalf("updated row mismatch: %+v", got)
	}
}

func TestUpdateManualProxy_ClearUsernameClearsEncryptedPassword(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "clear-auth", Host: "10.0.0.1", Port: 8080, Protocol: repo.ProtocolHTTP,
		Username: "alice", Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := repo.UpdateManualProxy(ctx, db.DB, mk, id, repo.ManualProxyInput{
		Name: "clear-auth", Host: "10.0.0.1", Port: 8080, Protocol: repo.ProtocolHTTP,
		Username: "", Password: "",
	}); err != nil {
		t.Fatalf("clearing username failed: %v", err)
	}

	cur, err := repo.GetUpstream(ctx, db.DB, id)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Username != "" {
		t.Errorf("username = %q, want empty", cur.Username)
	}
	if len(cur.EncryptedPassword) != 0 {
		t.Errorf("encrypted_password len = %d, want 0", len(cur.EncryptedPassword))
	}

	all, err := repo.ListAllResolvedUpstreams(ctx, db.DB, mk)
	if err != nil {
		t.Fatal(err)
	}
	if all[id].Password != "" {
		t.Errorf("resolved password = %q, want empty", all[id].Password)
	}
}

func TestUpdateManualProxy_DuplicateName(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	if _, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "a", Host: "h", Port: 80, Protocol: repo.ProtocolHTTP,
	}); err != nil {
		t.Fatal(err)
	}
	id2, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "b", Host: "h", Port: 80, Protocol: repo.ProtocolHTTP,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = repo.UpdateManualProxy(ctx, db.DB, mk, id2, repo.ManualProxyInput{
		Name: "a", Host: "h", Port: 80, Protocol: repo.ProtocolHTTP,
	})
	if !errors.Is(err, repo.ErrManualNameInUse) {
		t.Fatalf("expected ErrManualNameInUse, got %v", err)
	}
}

func TestDeleteManualProxy_NotInUse(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "tmp", Host: "h", Port: 80, Protocol: repo.ProtocolHTTP,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteManualProxy(ctx, db.DB, id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := repo.GetUpstream(ctx, db.DB, id); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestDeleteManualProxy_InUseBlocks(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	id, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "tmp", Host: "h", Port: 80, Protocol: repo.ProtocolHTTP,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertLocalUser(ctx, db.DB, "alice", "pw", ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateLocalUserMapping(ctx, db.DB, "alice", &id); err != nil {
		t.Fatal(err)
	}

	err = repo.DeleteManualProxy(ctx, db.DB, id)
	var inUse *repo.ErrUpstreamInUse
	if !errors.As(err, &inUse) {
		t.Fatalf("expected ErrUpstreamInUse, got %v", err)
	}
	if len(inUse.ReferencingUsers) != 1 || inUse.ReferencingUsers[0].Username != "alice" {
		t.Errorf("ReferencingUsers wrong: %+v", inUse.ReferencingUsers)
	}
}

func TestListManualProxies_FiltersWebshare(t *testing.T) {
	db := store.MustOpenInMemoryTest(t)
	mk := mustKey(t)
	ctx := context.Background()

	// Insert a webshare row via direct SQL to mimic sync output.
	if _, err := db.DB.ExecContext(ctx,
		`INSERT INTO api_keys (label, encrypted_key, added_at) VALUES ('k', X'00', datetime('now'))`,
	); err != nil {
		t.Fatal(err)
	}
	var keyID int64
	_ = db.DB.QueryRow(`SELECT last_insert_rowid()`).Scan(&keyID)
	if _, err := db.DB.ExecContext(ctx, `
		INSERT INTO upstream_proxies
			(id, source, source_api_key_id, host, port, encrypted_password, protocol, last_seen_at)
		VALUES ('w_id_for_test1', 'webshare', ?, '1.1.1.1', 80, X'00', 'http', datetime('now'))
	`, keyID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.InsertManualProxy(ctx, db.DB, mk, repo.ManualProxyInput{
		Name: "m", Host: "2.2.2.2", Port: 80, Protocol: repo.ProtocolHTTP,
	}); err != nil {
		t.Fatal(err)
	}

	manuals, err := repo.ListManualProxies(ctx, db.DB)
	if err != nil {
		t.Fatal(err)
	}
	if len(manuals) != 1 {
		t.Fatalf("expected 1 manual proxy, got %d", len(manuals))
	}
	if manuals[0].ManualName != "m" {
		t.Errorf("got %q", manuals[0].ManualName)
	}
}

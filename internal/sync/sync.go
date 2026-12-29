// Package sync implements the webshare proxy-list sync workflow. One
// SyncKey call corresponds to one API key: fetch the full upstream list,
// reconcile against the local SQLite cache, and update ApiKey.LastSyncedAt.
// SyncKeys orchestrates bounded-concurrency multi-key syncs.
package sync

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strconv"
	stdsync "sync"
	"time"

	"github.com/guofan/pio/internal/crypto"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/webshare"
)

const (
	upstreamPasswordAAD = "upstream_proxies.encrypted_password"

	// DefaultSyncConcurrency is the default upper bound on how many API keys
	// SyncKeys fetches and reconciles in parallel.
	DefaultSyncConcurrency = 4
)

// Fetcher is the seam between the sync service and webshare.Client. The
// real implementation is the webshare package; tests supply a fake.
type Fetcher interface {
	ListProxies(ctx context.Context) ([]webshare.Proxy, error)
	GetConfig(ctx context.Context) (*webshare.Config, error)
	Replace(ctx context.Context, req webshare.ReplaceRequest) (*webshare.ReplaceResult, error)
}

// FetcherFactory builds a Fetcher from a decrypted API key. Production
// uses DefaultFetcherFactory; tests inject a fake.
type FetcherFactory func(apiKey string) Fetcher

// DefaultFetcherFactory returns a real webshare client backed by the
// process-wide http.DefaultClient.
func DefaultFetcherFactory(apiKey string) Fetcher {
	return webshare.New(apiKey, nil)
}

// Service owns one *sql.DB and the master key. It is safe for concurrent
// SyncKey calls across different keys (which run in parallel) and on the same
// keyID (which serialize via a per-key mutex).
type Service struct {
	db         *sql.DB
	masterKey  []byte
	pwdCipher  *crypto.Cipher
	pwdAAD     []byte
	newFetcher FetcherFactory
	// now is injectable for deterministic tests.
	now func() time.Time

	keyMuMu stdsync.Mutex
	keyMus  map[int64]*stdsync.Mutex
	// writeMu serializes the SQLite write transaction across concurrent keys
	// so deferred transactions don't race to upgrade from read to write and
	// fail with SQLITE_BUSY_SNAPSHOT. Network fetches still run in parallel.
	writeMu stdsync.Mutex
}

// NewService wires a sync service.
func NewService(db *sql.DB, masterKey []byte, factory FetcherFactory) *Service {
	if factory == nil {
		factory = DefaultFetcherFactory
	}
	pwdCipher, _ := crypto.NewCipher(masterKey)
	return &Service{
		db:         db,
		masterKey:  masterKey,
		pwdCipher:  pwdCipher,
		pwdAAD:     crypto.ColumnAAD(upstreamPasswordAAD),
		newFetcher: factory,
		now:        time.Now,
		keyMus:     make(map[int64]*stdsync.Mutex),
	}
}

func (s *Service) lockKey(keyID int64) func() {
	s.keyMuMu.Lock()
	if s.keyMus == nil {
		s.keyMus = make(map[int64]*stdsync.Mutex)
	}
	mu, ok := s.keyMus[keyID]
	if !ok {
		mu = &stdsync.Mutex{}
		s.keyMus[keyID] = mu
	}
	s.keyMuMu.Unlock()

	mu.Lock()
	return mu.Unlock
}

// StableID returns the 16-hex-char prefix of sha1("host:port:username"),
// the canonical primary key for an upstream proxy. Stable across syncs
// and across rotation of webshare's own internal IDs.
func StableID(host string, port int, username string) string {
	var stack [64]byte
	buf := append(stack[:0], host...)
	buf = append(buf, ':')
	buf = strconv.AppendInt(buf, int64(port), 10)
	buf = append(buf, ':')
	buf = append(buf, username...)
	sum := sha1.Sum(buf)
	var hexOut [16]byte
	hex.Encode(hexOut[:], sum[:8])
	return string(hexOut[:])
}

// SyncKeys runs SyncKey concurrently across keyIDs, bounded to maxConcurrency
// parallel workers (defaulting to DefaultSyncConcurrency when <= 0). Failures
// are isolated per key: one failing or retrying key does not cancel or block
// healthy sibling keys. Returns nil when every key succeeds, or a map of
// keyID -> error for failed keys.
func (s *Service) SyncKeys(ctx context.Context, keyIDs []int64, maxConcurrency int) map[int64]error {
	if len(keyIDs) == 0 {
		return nil
	}
	if maxConcurrency <= 0 {
		maxConcurrency = DefaultSyncConcurrency
	}
	if maxConcurrency > len(keyIDs) {
		maxConcurrency = len(keyIDs)
	}

	sem := make(chan struct{}, maxConcurrency)
	var wg stdsync.WaitGroup
	var errMu stdsync.Mutex
	errs := make(map[int64]error)

	for _, keyID := range keyIDs {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			errMu.Lock()
			errs[keyID] = ctx.Err()
			errMu.Unlock()
			continue
		}
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := s.SyncKey(ctx, id); err != nil {
				errMu.Lock()
				errs[id] = err
				errMu.Unlock()
			}
		}(keyID)
	}
	wg.Wait()
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// SyncKey reconciles upstream_proxies for the given API key with the live
// webshare response. On success, ApiKey.LastSyncedAt is set and
// LastSyncError cleared. On error, LastSyncError is set and LastSyncedAt
// is left untouched (so the UI can still show the most recent good sync).
func (s *Service) SyncKey(ctx context.Context, keyID int64) error {
	unlock := s.lockKey(keyID)
	defer unlock()

	pwdCipher := s.pwdCipher
	if pwdCipher == nil {
		var err error
		pwdCipher, err = crypto.NewCipher(s.masterKey)
		if err != nil {
			return fmt.Errorf("init password cipher: %w", err)
		}
	}
	pwdAAD := s.pwdAAD
	if pwdAAD == nil {
		pwdAAD = crypto.ColumnAAD(upstreamPasswordAAD)
	}

	plain, label, err := repo.GetApiKeyPlain(ctx, s.db, s.masterKey, keyID)
	if err != nil {
		return fmt.Errorf("load api key %d: %w", keyID, err)
	}

	fetcher := s.newFetcher(plain)
	proxies, fetchErr := fetcher.ListProxies(ctx)
	if fetchErr != nil {
		// Record the error on a best-effort basis; surface the original.
		s.writeMu.Lock()
		_ = repo.MarkApiKeySyncError(ctx, s.db, keyID, fetchErr.Error())
		s.writeMu.Unlock()
		return fmt.Errorf("fetch proxies for key %d: %w", keyID, fetchErr)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	existing, err := loadExistingUpstreams(ctx, tx, keyID, len(proxies))
	if err != nil {
		return err
	}

	sanitized := sanitizeLabel(label)

	// StableIDs present in this webshare response. Existing rows whose id is
	// absent here were rotated out and get deleted below; computing the set up
	// front lets the allocator free their display-name slots for reuse so a
	// same-country replacement keeps the old name.
	ids := make([]string, len(proxies))
	incoming := make(map[string]struct{}, len(proxies))
	for i, p := range proxies {
		id := StableID(p.ProxyAddress, p.Port, p.Username)
		ids[i] = id
		incoming[id] = struct{}{}
	}
	var alloc *seqAllocator

	var updateStmt, insertStmt, deleteStmt *sql.Stmt
	defer func() {
		if updateStmt != nil {
			_ = updateStmt.Close()
		}
		if insertStmt != nil {
			_ = insertStmt.Close()
		}
		if deleteStmt != nil {
			_ = deleteStmt.Close()
		}
	}()

	now := s.now().UTC()
	for i, p := range proxies {
		id := ids[i]

		if existingRow, ok := existing[id]; ok {
			// Existing row: refresh mutable metadata only when changed, and
			// leave display_name untouched so user renames stick — UNLESS the
			// stored name still uses the legacy "{CC}-{label}-{NN}" form,
			// in which case rewrite it to the canonical "{label}-{CC}-{NN}".
			displayName := existingRow.displayName
			displayNameChanged := false
			if _, _, legacySeq, isLegacy := parseLegacyDisplayName(existingRow.displayName); isLegacy {
				displayName = formatDisplayName(p.CountryCode, sanitized, legacySeq)
				displayNameChanged = displayName != existingRow.displayName
			}

			existingPwd, decErr := pwdCipher.Decrypt(existingRow.encryptedPassword, pwdAAD)
			passwordChanged := decErr != nil || string(existingPwd) != p.Password

			changed := existingRow.host != p.ProxyAddress ||
				existingRow.port != p.Port ||
				existingRow.username != p.Username ||
				passwordChanged ||
				existingRow.countryCode != p.CountryCode ||
				existingRow.cityName != p.CityName ||
				displayNameChanged
			if !changed {
				continue
			}

			encPwd := existingRow.encryptedPassword
			if passwordChanged {
				encPwd, err = pwdCipher.Encrypt([]byte(p.Password), pwdAAD)
				if err != nil {
					return fmt.Errorf("encrypt password: %w", err)
				}
			}
			if updateStmt == nil {
				updateStmt, err = tx.PrepareContext(ctx, `
					UPDATE upstream_proxies
					   SET host=?, port=?, username=?, encrypted_password=?,
					       country_code=?, city_name=?, display_name=?,
					       last_seen_at=?
					 WHERE id=?
				`)
				if err != nil {
					return fmt.Errorf("prepare update upstream: %w", err)
				}
			}
			if _, err := updateStmt.ExecContext(ctx,
				p.ProxyAddress, p.Port, p.Username, encPwd,
				p.CountryCode, p.CityName, displayName, now, id,
			); err != nil {
				return fmt.Errorf("update upstream %s: %w", id, err)
			}
			continue
		}

		// New row: encrypt password, allocate the lowest free seq for this
		// country, generate DisplayName.
		encPwd, err := pwdCipher.Encrypt([]byte(p.Password), pwdAAD)
		if err != nil {
			return fmt.Errorf("encrypt password: %w", err)
		}
		if alloc == nil {
			alloc = buildSeqAllocator(existing, incoming, sanitized)
		}
		dn := formatDisplayName(p.CountryCode, sanitized, alloc.next(p.CountryCode))
		if insertStmt == nil {
			// Set `source` explicitly rather than relying on the column DEFAULT —
			// the load path (loadExistingUpstreams) and the stale-row DELETE both
			// filter on source='webshare', so the value here is part of the
			// load/store invariant, not a cosmetic write.
			insertStmt, err = tx.PrepareContext(ctx, `
				INSERT INTO upstream_proxies
					(id, source, source_api_key_id, host, port, username, encrypted_password,
					 protocol, display_name, country_code, city_name, last_seen_at)
				VALUES (?, 'webshare', ?, ?, ?, ?, ?, 'http', ?, ?, ?, ?)
			`)
			if err != nil {
				return fmt.Errorf("prepare insert upstream: %w", err)
			}
		}
		if _, err := insertStmt.ExecContext(ctx,
			id, keyID, p.ProxyAddress, p.Port, p.Username, encPwd,
			dn, p.CountryCode, p.CityName, now,
		); err != nil {
			return fmt.Errorf("insert upstream %s: %w", id, err)
		}
	}

	// Proxies we used to know about for this key but no longer see have been
	// rotated out by Webshare — delete them outright instead of keeping dead
	// rows around to clutter the UI. Any local_user mapped to one is
	// auto-unmapped by the FK (ON DELETE SET NULL) and flagged broken on the
	// next routing rebuild. Guard on source='webshare' so a future bug that
	// mis-tags a manual row with a source_api_key_id can never delete the
	// user's manual entries.
	for id := range existing {
		if _, ok := incoming[id]; ok {
			continue
		}
		if deleteStmt == nil {
			deleteStmt, err = tx.PrepareContext(ctx,
				`DELETE FROM upstream_proxies WHERE id=? AND source='webshare'`,
			)
			if err != nil {
				return fmt.Errorf("prepare delete stale: %w", err)
			}
		}
		if _, err := deleteStmt.ExecContext(ctx, id); err != nil {
			return fmt.Errorf("delete stale %s: %w", id, err)
		}
	}

	// Refresh last_seen_at for all surviving webshare rows of this key in one
	// bulk statement so unchanged rows keep accurate timestamps without
	// per-row UPDATE statements.
	if _, err := tx.ExecContext(ctx,
		`UPDATE upstream_proxies SET last_seen_at = ? WHERE source_api_key_id = ? AND source = 'webshare'`,
		now, keyID,
	); err != nil {
		return fmt.Errorf("refresh last_seen_at for key %d: %w", keyID, err)
	}

	if err := repo.MarkApiKeySyncSuccess(ctx, tx, keyID, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// ReplaceByIP replaces the single webshare proxy with the given IP under
// keyID, sourcing the new proxy from rw (a country or ASN). With dryRun=true
// the Webshare API only simulates (no quota, no swap) and still reports the
// removed/added counts. The caller is responsible for re-syncing the key
// afterwards (and rebuilding routing) so the local DB reflects the change.
func (s *Service) ReplaceByIP(ctx context.Context, keyID int64, ip string, rw webshare.ReplaceWith, dryRun bool) (*webshare.ReplaceResult, error) {
	plain, _, err := repo.GetApiKeyPlain(ctx, s.db, s.masterKey, keyID)
	if err != nil {
		return nil, fmt.Errorf("load api key %d: %w", keyID, err)
	}
	return s.newFetcher(plain).Replace(ctx, webshare.ReplaceRequest{
		ToReplace:   webshare.ReplaceTarget{Type: "ip_address", IPAddresses: []string{ip}},
		ReplaceWith: []webshare.ReplaceWith{rw},
		DryRun:      dryRun,
	})
}

// WebshareConfig returns the account's available countries/ASNs (for the
// replacement UI's dropdowns) for the given key.
func (s *Service) WebshareConfig(ctx context.Context, keyID int64) (*webshare.Config, error) {
	plain, _, err := repo.GetApiKeyPlain(ctx, s.db, s.masterKey, keyID)
	if err != nil {
		return nil, fmt.Errorf("load api key %d: %w", keyID, err)
	}
	return s.newFetcher(plain).GetConfig(ctx)
}

type existingUpstream struct {
	id                string
	host              string
	port              int
	username          string
	encryptedPassword []byte
	countryCode       string
	cityName          string
	displayName       string
}

func loadExistingUpstreams(ctx context.Context, tx *sql.Tx, keyID int64, sizeHint int) (map[string]existingUpstream, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, host, port, username, encrypted_password, country_code, city_name, display_name
		   FROM upstream_proxies
		  WHERE source_api_key_id = ? AND source = 'webshare'`,
		keyID,
	)
	if err != nil {
		return nil, fmt.Errorf("load existing upstreams: %w", err)
	}
	defer rows.Close()
	out := make(map[string]existingUpstream, sizeHint)
	for rows.Next() {
		var e existingUpstream
		if err := rows.Scan(
			&e.id, &e.host, &e.port, &e.username, &e.encryptedPassword,
			&e.countryCode, &e.cityName, &e.displayName,
		); err != nil {
			return nil, err
		}
		out[e.id] = e
	}
	return out, rows.Err()
}

// buildSeqAllocator seeds a seqAllocator with the canonical seq numbers that
// will still be occupied after this sync, so newly inserted rows fill the
// lowest free slot per country instead of always climbing. Only rows that
// survive the sync (their id reappears in the webshare response) are reserved:
//   - canonical names in this key's {label}-{CC}-{NN} namespace keep their seq;
//   - legacy-form survivors are about to be rewritten to canonical with their
//     existing number (see the update branch in syncTx), so reserve that too —
//     otherwise a new row could collide with the rewritten name.
//
// Rows being deleted are intentionally omitted so their slots free up for
// reuse — that is what lets a same-country replacement keep the old display
// name. User-renamed rows fall outside the canonical namespace and can't
// collide, so they're ignored.
func buildSeqAllocator(existing map[string]existingUpstream, surviving map[string]struct{}, sanitizedLabel string) *seqAllocator {
	a := newSeqAllocator()
	for id, e := range existing {
		if _, ok := surviving[id]; !ok {
			continue
		}
		if cc, lab, n, ok := parseDisplayName(e.displayName); ok && cc == e.countryCode && lab == sanitizedLabel {
			a.reserve(cc, n)
			continue
		}
		if _, _, n, ok := parseLegacyDisplayName(e.displayName); ok {
			a.reserve(e.countryCode, n)
		}
	}
	return a
}


// Package registry tracks every active proxied connection so Phase 4's
// hot-switch path can force them closed when the mapping that anchors
// them changes.
//
// One ActiveConnection corresponds to one (client ↔ upstream) bridge.
// The registry is in-memory only: it's recreated from scratch on every
// process start, since restarting a daemon necessarily severs every
// real connection anyway.
package registry

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ActiveConnection is the in-memory record for one live connection.
// CancelFunc is invoked from CloseByUserUpstream to wake the connection's
// bridge goroutine via its derived ctx → SetDeadline(now) → unblock Read.
type ActiveConnection struct {
	ID         uint64
	Username   string
	UpstreamID string
	ClientAddr string
	Protocol   string // "http" | "socks5"
	Target     string
	// Rule is the user domain rule that routed this connection, or "" when
	// it took the default route. Rule-routed connections are left out of the
	// (username, upstream) index: remapping a user's default doesn't change
	// their route, so CloseByUserUpstream must not reach them.
	Rule       string
	AcceptedAt time.Time
	BytesIn    atomic.Int64
	BytesOut   atomic.Int64
	CancelFunc context.CancelFunc
}

// ConnectionRegistry is safe for concurrent use.
type ConnectionRegistry struct {
	mu     sync.RWMutex
	nextID uint64
	conns  map[uint64]*ActiveConnection
	// byKey maps "username|upstreamID" to the set of default-routed conn IDs
	// (c.Rule == ""). CloseByUserUpstream walks this index without scanning
	// the full map.
	byKey map[string]map[uint64]struct{}
	// byUpstream maps upstreamID to the set of all conn IDs bridging through it.
	byUpstream map[string]map[uint64]struct{}
	// byUsername maps username to the set of all conn IDs owned by it.
	byUsername map[string]map[uint64]struct{}
	// orderedIDs tracks registered IDs in strictly ascending insertion order
	// for O(log C + L) cursor pagination. Deregistered IDs become tombstones
	// trimmed from the prefix or compacted lazily in place.
	orderedIDs []uint64
}

// New returns an empty registry.
func New() *ConnectionRegistry {
	return &ConnectionRegistry{
		conns:      map[uint64]*ActiveConnection{},
		byKey:      map[string]map[uint64]struct{}{},
		byUpstream: map[string]map[uint64]struct{}{},
		byUsername: map[string]map[uint64]struct{}{},
	}
}

func addToIndex(idx map[string]map[uint64]struct{}, key string, id uint64) {
	set, ok := idx[key]
	if !ok {
		set = map[uint64]struct{}{}
		idx[key] = set
	}
	set[id] = struct{}{}
}

func removeFromIndex(idx map[string]map[uint64]struct{}, key string, id uint64) {
	if set, ok := idx[key]; ok {
		delete(set, id)
		if len(set) == 0 {
			delete(idx, key)
		}
	}
}

// Register assigns an ID, stores the connection, and returns its ID.
func (r *ConnectionRegistry) Register(c *ActiveConnection) uint64 {
	var key string
	if c.Rule == "" {
		key = c.Username + "|" + c.UpstreamID
	}
	r.mu.Lock()
	r.nextID++
	id := r.nextID
	c.ID = id
	r.conns[id] = c
	r.orderedIDs = append(r.orderedIDs, id)
	if c.Rule == "" {
		addToIndex(r.byKey, key, id)
	}
	addToIndex(r.byUpstream, c.UpstreamID, id)
	addToIndex(r.byUsername, c.Username, id)
	r.mu.Unlock()
	return id
}

// Deregister removes the connection from all indexes and lazily compacts
// orderedIDs.
func (r *ConnectionRegistry) Deregister(id uint64) {
	r.mu.Lock()
	if c, ok := r.conns[id]; ok {
		if c.Rule == "" {
			removeFromIndex(r.byKey, c.Username+"|"+c.UpstreamID, id)
		}
		removeFromIndex(r.byUpstream, c.UpstreamID, id)
		removeFromIndex(r.byUsername, c.Username, id)
		delete(r.conns, id)

		// Trim dead prefix entries.
		trim := 0
		for trim < len(r.orderedIDs) {
			if _, alive := r.conns[r.orderedIDs[trim]]; alive {
				break
			}
			trim++
		}
		if trim > 0 {
			r.orderedIDs = r.orderedIDs[trim:]
		}
		if len(r.orderedIDs) == 0 {
			r.orderedIDs = nil
		} else if len(r.orderedIDs) > 1024 && len(r.orderedIDs) > 2*len(r.conns) {
			// Compact remaining live IDs in place.
			dst := r.orderedIDs[:0]
			for _, oid := range r.orderedIDs {
				if _, alive := r.conns[oid]; alive {
					dst = append(dst, oid)
				}
			}
			r.orderedIDs = dst
		}
	}
	r.mu.Unlock()
}

// CloseAll cancels every currently registered connection once in a single pass
// and returns the count of cancels issued.
func (r *ConnectionRegistry) CloseAll() int {
	r.mu.RLock()
	cancels := make([]context.CancelFunc, 0, len(r.conns))
	for _, c := range r.conns {
		cancels = append(cancels, c.CancelFunc)
	}
	r.mu.RUnlock()
	for _, cancel := range cancels {
		if cancel != nil {
			cancel()
		}
	}
	return len(cancels)
}

// CloseByUserUpstream cancels every connection currently registered under
// (username, upstreamID) and returns the count of cancels issued. Phase 4's
// hot-switch calls this with the OLD (username, upstreamID) pair after
// the routing-state pointer swap.
func (r *ConnectionRegistry) CloseByUserUpstream(username, upstreamID string) int {
	key := username + "|" + upstreamID
	r.mu.RLock()
	ids := r.byKey[key]
	cancels := make([]context.CancelFunc, 0, len(ids))
	for id := range ids {
		if c, ok := r.conns[id]; ok {
			cancels = append(cancels, c.CancelFunc)
		}
	}
	r.mu.RUnlock()
	for _, cancel := range cancels {
		if cancel != nil {
			cancel()
		}
	}
	return len(cancels)
}

// CloseByUpstream cancels every connection currently bridging through the
// given upstream ID, regardless of which username (or universal/display-name
// route) opened it. The per-username/per-mapping CancelGroup machinery can't
// reach universal-password connections — they aren't anchored to a local user
// — so this upstream-scoped sweep is how an upstream edit or delete tears
// those bridges down within ~1 TCP RTT. Returns the count of cancels issued.
func (r *ConnectionRegistry) CloseByUpstream(upstreamID string) int {
	r.mu.RLock()
	ids := r.byUpstream[upstreamID]
	cancels := make([]context.CancelFunc, 0, len(ids))
	for id := range ids {
		if c, ok := r.conns[id]; ok {
			cancels = append(cancels, c.CancelFunc)
		}
	}
	r.mu.RUnlock()
	for _, cancel := range cancels {
		if cancel != nil {
			cancel()
		}
	}
	return len(cancels)
}

// CloseByUsername cancels every connection currently registered under a
// username regardless of upstream. Used by API-key cascade-delete when
// the user's mapping is being nulled.
func (r *ConnectionRegistry) CloseByUsername(username string) int {
	r.mu.RLock()
	ids := r.byUsername[username]
	cancels := make([]context.CancelFunc, 0, len(ids))
	for id := range ids {
		if c, ok := r.conns[id]; ok {
			cancels = append(cancels, c.CancelFunc)
		}
	}
	r.mu.RUnlock()
	for _, cancel := range cancels {
		if cancel != nil {
			cancel()
		}
	}
	return len(cancels)
}

// CloseWhere cancels every connection of username for which pred reports
// true and returns the count. Used after a user's domain rules change to close
// exactly the connections whose route changed.
func (r *ConnectionRegistry) CloseWhere(username string, pred func(Snapshot) bool) int {
	type candidate struct {
		snap   Snapshot
		cancel context.CancelFunc
	}
	r.mu.RLock()
	ids := r.byUsername[username]
	candidates := make([]candidate, 0, len(ids))
	for id := range ids {
		if c, ok := r.conns[id]; ok {
			candidates = append(candidates, candidate{
				snap:   c.snapshot(),
				cancel: c.CancelFunc,
			})
		}
	}
	r.mu.RUnlock()

	closed := 0
	for _, cand := range candidates {
		if pred(cand.snap) {
			if cand.cancel != nil {
				cand.cancel()
			}
			closed++
		}
	}
	return closed
}

// Snapshot returns a flat copy of every active connection's metadata.
// Safe for use in REST GET /api/v1/connections.
type Snapshot struct {
	ID         uint64
	Username   string
	UpstreamID string
	ClientAddr string
	Protocol   string
	Target     string
	Rule       string
	AcceptedAt time.Time
	BytesIn    int64
	BytesOut   int64
}

func (c *ActiveConnection) snapshot() Snapshot {
	return Snapshot{
		ID: c.ID, Username: c.Username, UpstreamID: c.UpstreamID,
		ClientAddr: c.ClientAddr, Protocol: c.Protocol, Target: c.Target, Rule: c.Rule,
		AcceptedAt: c.AcceptedAt, BytesIn: c.BytesIn.Load(), BytesOut: c.BytesOut.Load(),
	}
}

// SnapshotAll returns every active conn's metadata. Caller is welcome to
// sort the slice however the UI wants.
func (r *ConnectionRegistry) SnapshotAll() []Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Snapshot, 0, len(r.conns))
	for _, c := range r.conns {
		out = append(out, c.snapshot())
	}
	return out
}

// SnapshotPage returns up to limit live connections with ID strictly greater
// than afterID in ascending ID order, along with whether more live connections
// remain after the returned page.
func (r *ConnectionRegistry) SnapshotPage(afterID uint64, limit int) (items []Snapshot, hasMore bool) {
	if limit <= 0 {
		return []Snapshot{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	start := 0
	if afterID > 0 {
		idx, found := slices.BinarySearch(r.orderedIDs, afterID)
		if found {
			idx++
		}
		start = idx
	}

	remaining := len(r.orderedIDs) - start
	if remaining <= 0 {
		return []Snapshot{}, false
	}
	items = make([]Snapshot, 0, min(limit, remaining))
	for i := start; i < len(r.orderedIDs); i++ {
		c, ok := r.conns[r.orderedIDs[i]]
		if !ok {
			continue
		}
		if len(items) == limit {
			hasMore = true
			break
		}
		items = append(items, c.snapshot())
	}
	return items, hasMore
}

// Len returns the current count of registered connections.
func (r *ConnectionRegistry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.conns)
}

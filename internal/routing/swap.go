package routing

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
)

// SwapUserMapping is the v4.1 §4.1 hot-switch primitive. Workflow:
//
//  1. mappingChangeMu.Lock()
//  2. RLock snapshot of current *RoutingState
//  3. Build new *RoutingState (pure; affected users get fresh
//     *ResolvedUser + *CancelGroup; unaffected share pointers)
//  4. BEGIN IMMEDIATE: UPDATE local_users + INSERT audit + COMMIT
//     (durability fence; on failure: release lock, return error, no swap)
//  5. routingMu.Lock() + pointer-swap + Unlock (microsecond hold)
//  6. Outside both locks: cancel OLD user's CancelGroup
//  7. mappingChangeMu.Unlock()
//
// onCancel is invoked AFTER step 5 with the old ResolvedUser; this is
// the seam where listeners' ConnectionRegistry.CloseByUserUpstream gets
// called. Pure routing logic stays here; the registry side-effect is
// injected so this package doesn't import registry.
//
// newUpstreamID == "" means "unmap" (set upstream_proxy_id NULL + broken=true).
func (c *Core) SwapUserMapping(ctx context.Context, username string, newUpstreamID string, onCancel func(oldUser *ResolvedUser)) error {
	c.mappingChangeMu.Lock()
	defer c.mappingChangeMu.Unlock()

	cur := c.Snapshot()
	if cur == nil {
		return errors.New("routing: state not hydrated")
	}
	oldUser, exists := cur.Users[username]
	if !exists {
		return repo.ErrNotFound
	}

	var newUser *ResolvedUser
	var dbUpstreamID *string
	if newUpstreamID == "" {
		// Unmap: keep the user, clear the mapping, mark broken.
		newUser = &ResolvedUser{
			Username:      oldUser.Username,
			PasswordPlain: oldUser.PasswordPlain,
			Broken:        true,
			CancelGroup:   NewCancelGroup(),
			RuleSpecs:     oldUser.RuleSpecs,
			Rules:         oldUser.Rules,
		}
	} else {
		newUp, ok := cur.Upstreams[newUpstreamID]
		if !ok {
			return fmt.Errorf("routing: upstream %s not found", newUpstreamID)
		}
		newUser = &ResolvedUser{
			Username:      oldUser.Username,
			PasswordPlain: oldUser.PasswordPlain,
			UpstreamID:    newUp.ID,
			Upstream:      &newUp.UpstreamProxy,
			UpstreamPwd:   newUp.Password,
			Broken:        false,
			CancelGroup:   NewCancelGroup(),
			RuleSpecs:     oldUser.RuleSpecs,
			Rules:         oldUser.Rules,
		}
		dbUpstreamID = &newUp.ID
	}

	// Durability fence: persist BEFORE in-memory swap so a crash between
	// step 4 and step 5 leaves SQLite with the new state; next boot
	// rehydrates consistently.
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	if err := repo.UpdateLocalUserMapping(ctx, tx, username, dbUpstreamID); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("persist mapping: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log (at, actor, action, detail) VALUES (?, 'ui', 'user_remap', ?)`,
		time.Now().UTC(),
		fmt.Sprintf(`{"username":%q,"old_upstream_id":%q,"new_upstream_id":%q}`,
			username, oldUser.UpstreamID, newUpstreamID),
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("persist audit: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}

	// Build new RoutingState — affected user gets the freshly-allocated
	// ResolvedUser (which carries a fresh CancelGroup); unaffected users
	// share pointers with the previous state for efficiency.
	newUsers := make(map[string]*ResolvedUser, len(cur.Users))
	for u, ru := range cur.Users {
		if u == username {
			newUsers[u] = newUser
			continue
		}
		newUsers[u] = ru
	}
	next := &RoutingState{
		Users:     newUsers,
		Upstreams: cur.Upstreams,
		// A user-mapping swap touches no upstream definitions, so the
		// display-name index and universal password carry over unchanged.
		ByDisplayName: cur.ByDisplayName,
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	}
	c.Swap(next)

	// Cancel old mapping's CancelGroup outside both locks — bridge
	// goroutines wake via SetDeadline(now) and unwind within ~1 TCP RTT.
	if onCancel != nil {
		onCancel(oldUser)
	}
	return nil
}

// RebuildAfterSync rebuilds the routing state after a webshare sync has
// already committed its upstream changes to SQLite. Called by sync.Service
// at the end of its workflow, AFTER its own SQLite COMMIT.
//
// onMappingBroken is invoked once per (username, oldUpstreamID) whose
// mapping is now Broken because the upstream was removed by the sync. Phase 4
// listeners hook this to close those users' active connections.
func (c *Core) RebuildAfterSync(ctx context.Context, onMappingBroken func(username, oldUpstreamID string)) error {
	c.mappingChangeMu.Lock()
	defer c.mappingChangeMu.Unlock()

	cur := c.Snapshot()
	upstreams, err := repo.ListAllResolvedUpstreams(ctx, c.db, c.masterKey)
	if err != nil {
		return fmt.Errorf("list upstreams: %w", err)
	}

	newUsers := make(map[string]*ResolvedUser, len(cur.Users))
	var nowBroken []brokenInfo
	for username, ru := range cur.Users {
		wasBroken := ru.Broken
		nru := &ResolvedUser{
			Username:      ru.Username,
			PasswordPlain: ru.PasswordPlain,
			Broken:        false,
			CancelGroup:   ru.CancelGroup, // keep — only swap CG for users whose mapping CHANGES
			RuleSpecs:     ru.RuleSpecs,
			Rules:         resolveRules(ru.RuleSpecs, upstreams),
		}
		if ru.UpstreamID != "" {
			nru.UpstreamID = ru.UpstreamID
			if up, ok := upstreams[ru.UpstreamID]; ok {
				nru.Upstream = &up.UpstreamProxy
				nru.UpstreamPwd = up.Password
			} else {
				nru.Broken = true
			}
		} else {
			nru.Broken = true
		}
		if nru.Broken && !wasBroken {
			// New brokenness; need to cancel any in-flight conns under
			// the old (username, upstream) pair.
			nru.CancelGroup = NewCancelGroup()
			nowBroken = append(nowBroken, brokenInfo{username: username, oldUpstreamID: ru.UpstreamID})
		}
		newUsers[username] = nru
	}

	next := &RoutingState{
		Users:     newUsers,
		Upstreams: upstreams,
		// Rebuild the display-name index from the freshly-synced upstreams
		// (display names may have changed). The universal password itself is
		// unchanged by a sync, so carry it over.
		ByDisplayName: buildDisplayNameRoutes(upstreams),
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	}
	c.Swap(next)

	// Outside both locks: cancel old CancelGroups for users that became Broken.
	if onMappingBroken != nil {
		for _, b := range nowBroken {
			// Use the OLD ResolvedUser to access its old CancelGroup.
			if oldRU, ok := cur.Users[b.username]; ok && oldRU.CancelGroup != nil {
				oldRU.CancelGroup.Cancel()
			}
			onMappingBroken(b.username, b.oldUpstreamID)
		}
	}
	return nil
}

type brokenInfo struct {
	username      string
	oldUpstreamID string
}

// RebuildForUpstreamChange rebuilds routing state after a manual upstream's
// identity fields (host/port/protocol/username/password) were edited or it
// was deleted. Unlike RebuildAfterSync (which only cycles CancelGroup on
// Broken transitions), this helper rotates the CG for every user whose
// UpstreamID == changedID — so in-flight bridges to the now-stale upstream
// definition are torn down within ~1 TCP RTT.
//
// onUpstreamChanged is invoked once per (username, oldUpstreamID) whose
// CancelGroup got rotated; listeners hook this to walk their connection
// registries.
func (c *Core) RebuildForUpstreamChange(ctx context.Context, changedID string, onUpstreamChanged func(username, oldUpstreamID string)) error {
	// Guard: empty changedID would match every unmapped user (UpstreamID=="")
	// and spuriously rotate their CancelGroup. Refuse — callers must supply
	// a real id.
	if changedID == "" {
		return fmt.Errorf("routing: RebuildForUpstreamChange requires a non-empty upstream id")
	}
	c.mappingChangeMu.Lock()
	defer c.mappingChangeMu.Unlock()

	cur := c.Snapshot()
	upstreams, err := repo.ListAllResolvedUpstreams(ctx, c.db, c.masterKey)
	if err != nil {
		return fmt.Errorf("list upstreams: %w", err)
	}

	newUsers := make(map[string]*ResolvedUser, len(cur.Users))
	var rotated []brokenInfo
	for username, ru := range cur.Users {
		nru := &ResolvedUser{
			Username:      ru.Username,
			PasswordPlain: ru.PasswordPlain,
			UpstreamID:    ru.UpstreamID,
			CancelGroup:   ru.CancelGroup, // default: keep
			RuleSpecs:     ru.RuleSpecs,
			Rules:         resolveRules(ru.RuleSpecs, upstreams),
		}
		if ru.UpstreamID != "" {
			if up, ok := upstreams[ru.UpstreamID]; ok {
				nru.Upstream = &up.UpstreamProxy
				nru.UpstreamPwd = up.Password
			} else {
				nru.Broken = true
			}
		} else {
			nru.Broken = true
		}
		// If this user maps to the changed upstream, rotate the CG so any
		// active bridges using the old upstream tuple get torn down even
		// when the row still exists (the common edit-in-place path).
		if ru.UpstreamID == changedID {
			nru.CancelGroup = NewCancelGroup()
			rotated = append(rotated, brokenInfo{username: username, oldUpstreamID: ru.UpstreamID})
		}
		newUsers[username] = nru
	}

	next := &RoutingState{
		Users:     newUsers,
		Upstreams: upstreams,
		// The edited upstream may have changed its display name or identity
		// tuple — rebuild the index from the fresh upstreams.
		ByDisplayName: buildDisplayNameRoutes(upstreams),
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	}
	c.Swap(next)

	// Cancel old CG outside locks; the listener callback closes the
	// active connections registered under the old (user, upstream) tuple.
	if onUpstreamChanged != nil {
		for _, r := range rotated {
			if oldRU, ok := cur.Users[r.username]; ok && oldRU.CancelGroup != nil {
				oldRU.CancelGroup.Cancel()
			}
			onUpstreamChanged(r.username, r.oldUpstreamID)
		}
	}
	return nil
}

// SwapAddUser inserts a newly-created unmapped local user (Broken: true) into
// the routing snapshot without scanning SQLite or reallocating existing users
// or upstreams.
func (c *Core) SwapAddUser(username, passwordPlain string) error {
	c.mappingChangeMu.Lock()
	defer c.mappingChangeMu.Unlock()

	cur := c.Snapshot()
	if cur == nil {
		return errors.New("routing: state not hydrated")
	}

	newUsers := make(map[string]*ResolvedUser, len(cur.Users)+1)
	for u, ru := range cur.Users {
		newUsers[u] = ru
	}
	newUsers[username] = &ResolvedUser{
		Username:      username,
		PasswordPlain: passwordPlain,
		Broken:        true,
		CancelGroup:   NewCancelGroup(),
	}
	c.Swap(&RoutingState{
		Users:         newUsers,
		Upstreams:     cur.Upstreams,
		ByDisplayName: cur.ByDisplayName,
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	})
	return nil
}

// SwapUserPassword updates a single local user's PasswordPlain in the routing
// snapshot while preserving their CancelGroup, Upstream, and Rules, and sharing
// all other users, upstreams, display-name routes, and universal password.
func (c *Core) SwapUserPassword(username, passwordPlain string) error {
	c.mappingChangeMu.Lock()
	defer c.mappingChangeMu.Unlock()

	cur := c.Snapshot()
	if cur == nil {
		return errors.New("routing: state not hydrated")
	}
	oldUser, exists := cur.Users[username]
	if !exists {
		return repo.ErrNotFound
	}

	nu := *oldUser
	nu.PasswordPlain = passwordPlain

	newUsers := make(map[string]*ResolvedUser, len(cur.Users))
	for u, ru := range cur.Users {
		newUsers[u] = ru
	}
	newUsers[username] = &nu

	c.Swap(&RoutingState{
		Users:         newUsers,
		Upstreams:     cur.Upstreams,
		ByDisplayName: cur.ByDisplayName,
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	})
	return nil
}

// SwapDeleteUser removes a local user from the routing snapshot and cancels
// the removed user's old CancelGroup outside both locks.
func (c *Core) SwapDeleteUser(username string) error {
	var oldCancelGroup *CancelGroup

	c.mappingChangeMu.Lock()
	cur := c.Snapshot()
	if cur == nil {
		c.mappingChangeMu.Unlock()
		return errors.New("routing: state not hydrated")
	}
	oldUser, exists := cur.Users[username]
	if !exists {
		c.mappingChangeMu.Unlock()
		return repo.ErrNotFound
	}
	oldCancelGroup = oldUser.CancelGroup

	newUsers := make(map[string]*ResolvedUser, len(cur.Users)-1)
	for u, ru := range cur.Users {
		if u == username {
			continue
		}
		newUsers[u] = ru
	}
	c.Swap(&RoutingState{
		Users:         newUsers,
		Upstreams:     cur.Upstreams,
		ByDisplayName: cur.ByDisplayName,
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	})
	c.mappingChangeMu.Unlock()

	if oldCancelGroup != nil {
		oldCancelGroup.Cancel()
	}
	return nil
}

// SwapUniversalPassword replaces only UniversalPwd in the routing snapshot,
// sharing Users, Upstreams, and ByDisplayName directly.
func (c *Core) SwapUniversalPassword(passwordPlain string) error {
	c.mappingChangeMu.Lock()
	defer c.mappingChangeMu.Unlock()

	cur := c.Snapshot()
	if cur == nil {
		return errors.New("routing: state not hydrated")
	}
	c.Swap(&RoutingState{
		Users:         cur.Users,
		Upstreams:     cur.Upstreams,
		ByDisplayName: cur.ByDisplayName,
		UniversalPwd:  passwordPlain,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	})
	return nil
}

// updateDisplayNameRoutes incrementally reconciles only oldName and newName in
// ByDisplayName after a single upstream insert, update, or delete. Unaffected
// display names preserve their existing *DisplayNameRoute (and CancelGroup).
func updateDisplayNameRoutes(
	curRoutes map[string]*DisplayNameRoute,
	newUpstreams map[string]*repo.ResolvedUpstream,
	oldName, newName string,
) map[string]*DisplayNameRoute {
	if oldName == "" && newName == "" {
		return curRoutes
	}
	routes := make(map[string]*DisplayNameRoute, len(curRoutes)+1)
	for name, route := range curRoutes {
		routes[name] = route
	}

	var oldCount, newCount int
	var oldMatch, newMatch *repo.ResolvedUpstream
	same := oldName == newName
	for _, up := range newUpstreams {
		if oldName != "" && up.DisplayName == oldName {
			oldCount++
			oldMatch = up
		}
		if !same && newName != "" && up.DisplayName == newName {
			newCount++
			newMatch = up
		}
	}

	if oldName != "" {
		if oldCount == 1 {
			routes[oldName] = &DisplayNameRoute{
				Upstream:    &oldMatch.UpstreamProxy,
				UpstreamPwd: oldMatch.Password,
				CancelGroup: NewCancelGroup(),
			}
		} else {
			delete(routes, oldName)
		}
	}
	if !same && newName != "" {
		if newCount == 1 {
			routes[newName] = &DisplayNameRoute{
				Upstream:    &newMatch.UpstreamProxy,
				UpstreamPwd: newMatch.Password,
				CancelGroup: NewCancelGroup(),
			}
		} else {
			delete(routes, newName)
		}
	}
	return routes
}

func ruleSpecsReferenceUpstream(specs []model.UserRule, upstreamID string) bool {
	for _, s := range specs {
		if s.UpstreamProxyID != nil && *s.UpstreamProxyID == upstreamID {
			return true
		}
	}
	return false
}

// SwapUpstreamUpsert fetches and decrypts a single upstream row by id, updates
// Upstreams, ByDisplayName, and only affected Users via copy-on-write, swaps
// the snapshot, and rotates/cancels CancelGroups outside both locks for users
// mapped to id.
func (c *Core) SwapUpstreamUpsert(ctx context.Context, id string, onUpstreamChanged func(username, oldUpstreamID string)) error {
	if id == "" {
		return fmt.Errorf("routing: SwapUpstreamUpsert requires a non-empty upstream id")
	}

	var cur *RoutingState
	var rotated []brokenInfo

	c.mappingChangeMu.Lock()
	cur = c.Snapshot()
	if cur == nil {
		c.mappingChangeMu.Unlock()
		return errors.New("routing: state not hydrated")
	}
	up, err := repo.GetResolvedUpstream(ctx, c.db, c.masterKey, id)
	if err != nil {
		c.mappingChangeMu.Unlock()
		return fmt.Errorf("get upstream %s: %w", id, err)
	}

	var oldName string
	if oldUp, ok := cur.Upstreams[id]; ok {
		oldName = oldUp.DisplayName
	}

	newUpstreams := make(map[string]*repo.ResolvedUpstream, len(cur.Upstreams)+1)
	for k, v := range cur.Upstreams {
		newUpstreams[k] = v
	}
	newUpstreams[id] = up

	newByDisplayName := updateDisplayNameRoutes(cur.ByDisplayName, newUpstreams, oldName, up.DisplayName)

	newUsers := make(map[string]*ResolvedUser, len(cur.Users))
	for username, ru := range cur.Users {
		matchesDefault := ru.UpstreamID == id
		matchesRule := ruleSpecsReferenceUpstream(ru.RuleSpecs, id)
		if !matchesDefault && !matchesRule {
			newUsers[username] = ru
			continue
		}
		nru := *ru
		if matchesDefault {
			nru.Upstream = &up.UpstreamProxy
			nru.UpstreamPwd = up.Password
			nru.Broken = false
			nru.CancelGroup = NewCancelGroup()
			rotated = append(rotated, brokenInfo{username: username, oldUpstreamID: ru.UpstreamID})
		}
		if matchesRule {
			nru.Rules = resolveRules(ru.RuleSpecs, newUpstreams)
		}
		newUsers[username] = &nru
	}

	c.Swap(&RoutingState{
		Users:         newUsers,
		Upstreams:     newUpstreams,
		ByDisplayName: newByDisplayName,
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	})
	c.mappingChangeMu.Unlock()

	for _, r := range rotated {
		if oldRU, ok := cur.Users[r.username]; ok && oldRU.CancelGroup != nil {
			oldRU.CancelGroup.Cancel()
		}
		if onUpstreamChanged != nil {
			onUpstreamChanged(r.username, r.oldUpstreamID)
		}
	}
	return nil
}

// SwapUpstreamDelete removes a single upstream from the routing snapshot
// without querying SQLite, reconciles ByDisplayName incrementally, marks
// affected default mappings and domain rules Broken, and cancels old
// CancelGroups outside both locks.
func (c *Core) SwapUpstreamDelete(id string, onMappingBroken func(username, oldUpstreamID string)) error {
	if id == "" {
		return fmt.Errorf("routing: SwapUpstreamDelete requires a non-empty upstream id")
	}

	var cur *RoutingState
	var nowBroken []brokenInfo

	c.mappingChangeMu.Lock()
	cur = c.Snapshot()
	if cur == nil {
		c.mappingChangeMu.Unlock()
		return errors.New("routing: state not hydrated")
	}

	var oldName string
	if oldUp, ok := cur.Upstreams[id]; ok {
		oldName = oldUp.DisplayName
	}

	newUpstreams := make(map[string]*repo.ResolvedUpstream, len(cur.Upstreams))
	for k, v := range cur.Upstreams {
		if k == id {
			continue
		}
		newUpstreams[k] = v
	}

	newByDisplayName := updateDisplayNameRoutes(cur.ByDisplayName, newUpstreams, oldName, "")

	newUsers := make(map[string]*ResolvedUser, len(cur.Users))
	for username, ru := range cur.Users {
		matchesDefault := ru.UpstreamID == id
		matchesRule := ruleSpecsReferenceUpstream(ru.RuleSpecs, id)
		if !matchesDefault && !matchesRule {
			newUsers[username] = ru
			continue
		}
		nru := *ru
		if matchesDefault {
			nru.Upstream = nil
			nru.UpstreamPwd = ""
			nru.Broken = true
			if !ru.Broken {
				nru.CancelGroup = NewCancelGroup()
				nowBroken = append(nowBroken, brokenInfo{username: username, oldUpstreamID: ru.UpstreamID})
			}
		}
		if matchesRule {
			nru.Rules = resolveRules(ru.RuleSpecs, newUpstreams)
		}
		newUsers[username] = &nru
	}

	c.Swap(&RoutingState{
		Users:         newUsers,
		Upstreams:     newUpstreams,
		ByDisplayName: newByDisplayName,
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	})
	c.mappingChangeMu.Unlock()

	for _, b := range nowBroken {
		if oldRU, ok := cur.Users[b.username]; ok && oldRU.CancelGroup != nil {
			oldRU.CancelGroup.Cancel()
		}
		if onMappingBroken != nil {
			onMappingBroken(b.username, b.oldUpstreamID)
		}
	}
	return nil
}

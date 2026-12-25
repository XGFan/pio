package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
)

// ResolvedRule is one of a user's domain rules resolved against the snapshot's
// upstreams. Broken means the rule's upstream is gone: connections that match
// it are refused instead of falling back to the user's default route, so a
// deleted upstream never silently changes a domain's exit.
type ResolvedRule struct {
	Domain      string
	UpstreamID  string
	Upstream    *model.UpstreamProxy
	UpstreamPwd string
	Broken      bool
}

// ruleIndex holds immutable pre-built domain and IP lookup maps for a
// ResolvedUser's Rules. Pointers point into the user's immutable Rules slice.
type ruleIndex struct {
	domains map[string]*ResolvedRule
	ips     map[string]*ResolvedRule
}

func looksLikeIP(s string) bool {
	if len(s) == 0 {
		return false
	}
	last := s[len(s)-1]
	return (last >= '0' && last <= '9') || strings.IndexByte(s, ':') >= 0
}

func buildRuleIndex(rules []ResolvedRule) *ruleIndex {
	if len(rules) == 0 {
		return nil
	}
	idx := &ruleIndex{}
	for i := range rules {
		r := &rules[i]
		if looksLikeIP(r.Domain) {
			if addr, err := netip.ParseAddr(r.Domain); err == nil && addr.Zone() == "" {
				if idx.ips == nil {
					idx.ips = make(map[string]*ResolvedRule)
				}
				idx.ips[addr.Unmap().String()] = r
				continue
			}
		}
		if idx.domains == nil {
			idx.domains = make(map[string]*ResolvedRule, len(rules))
		}
		idx.domains[r.Domain] = r
	}
	return idx
}

// ErrInvalidRuleDomain is returned by NormalizeRuleDomain for input that is
// not a hostname or IP literal.
var ErrInvalidRuleDomain = errors.New("routing: invalid rule domain")

// ErrUnknownRuleUpstream is returned by SwapUserRules when a rule names an
// upstream the snapshot doesn't have.
var ErrUnknownRuleUpstream = errors.New("routing: rule upstream not found")

// NormalizeRuleDomain turns user input into the stored form of a rule domain.
// It accepts the spellings people paste from other tools for "this domain and
// its subdomains" ("+.example.com", "*.example.com", ".example.com") and
// stores all of them as "example.com", which is what every rule means.
func NormalizeRuleDomain(in string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(in))
	for _, p := range []string{"+.", "*.", "."} {
		if strings.HasPrefix(d, p) {
			d = d[len(p):]
			break
		}
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 {
		return "", ErrInvalidRuleDomain
	}
	if addr, err := netip.ParseAddr(strings.Trim(d, "[]")); err == nil && addr.Zone() == "" {
		return addr.Unmap().String(), nil
	}
	labels := strings.Split(d, ".")
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		// An all-digit last label is a partial IP ("1.2.3"), not a domain.
		return "", ErrInvalidRuleDomain
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalidRuleDomain
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", ErrInvalidRuleDomain
			}
		}
	}
	return d, nil
}

// parseTargetHost extracts the normalized host of a "host:port" (or bare host)
// proxy target and reports whether it is an IP literal, parsing the address
// once with netip.ParseAddr.
func parseTargetHost(target string) (host string, isIP bool) {
	h := target
	if splitHost, _, err := net.SplitHostPort(target); err == nil {
		h = splitHost
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if looksLikeIP(h) {
		if addr, err := netip.ParseAddr(h); err == nil && addr.Zone() == "" {
			return addr.Unmap().String(), true
		}
	}
	return strings.ToLower(h), false
}

// TargetHost extracts the lowercase host of a "host:port" (or bare host)
// proxy target, the form rules are matched against.
func TargetHost(target string) string {
	h, _ := parseTargetHost(target)
	return h
}

func hasDomainSuffix(host, domain string) bool {
	return len(host) > len(domain) &&
		host[len(host)-len(domain)-1] == '.' &&
		host[len(host)-len(domain):] == domain
}

func (u *ResolvedUser) matchRule(host string, isIP bool) *ResolvedRule {
	if len(u.Rules) == 0 {
		return nil
	}
	if u.ruleIndex != nil {
		if isIP {
			return u.ruleIndex.ips[host]
		}
		if len(u.ruleIndex.domains) == 0 {
			return nil
		}
		for s := host; ; {
			if r, ok := u.ruleIndex.domains[s]; ok {
				return r
			}
			dot := strings.IndexByte(s, '.')
			if dot < 0 {
				return nil
			}
			s = s[dot+1:]
		}
	}
	var best *ResolvedRule
	for i := range u.Rules {
		r := &u.Rules[i]
		if host != r.Domain && (isIP || !hasDomainSuffix(host, r.Domain)) {
			continue
		}
		if best == nil || len(r.Domain) > len(best.Domain) {
			best = r
		}
	}
	return best
}

// MatchRule returns the rule that routes host (as given by TargetHost), or
// nil when none matches. A domain rule matches its domain and every subdomain
// of it; an IP rule matches only that IP. The longest matching domain wins, so
// the result never depends on rule order.
func (u *ResolvedUser) MatchRule(host string) *ResolvedRule {
	if len(u.Rules) == 0 {
		return nil
	}
	isIP := false
	if looksLikeIP(host) {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
			isIP = true
			if addr.Is4In6() {
				host = addr.Unmap().String()
			}
		}
	}
	return u.matchRule(host, isIP)
}

// MatchTarget parses target ("host:port" or bare host) once and returns the
// matching rule, or nil when none matches.
func (u *ResolvedUser) MatchTarget(target string) *ResolvedRule {
	if len(u.Rules) == 0 {
		return nil
	}
	host, isIP := parseTargetHost(target)
	return u.matchRule(host, isIP)
}

// RouteFor reports the upstream a connection to host takes now and the rule
// that sends it there ("" for the default route). ok is false when the route
// is refused: the matching rule is broken, or no rule matches and the default
// mapping is broken.
func (u *ResolvedUser) RouteFor(host string) (upstreamID, rule string, ok bool) {
	if r := u.MatchRule(host); r != nil {
		return r.UpstreamID, r.Domain, !r.Broken && r.Upstream != nil
	}
	return u.UpstreamID, "", !u.Broken && u.Upstream != nil
}

// RouteForTarget is like RouteFor but accepts a raw "host:port" (or bare host)
// target and parses the host once.
func (u *ResolvedUser) RouteForTarget(target string) (upstreamID, rule string, ok bool) {
	if r := u.MatchTarget(target); r != nil {
		return r.UpstreamID, r.Domain, !r.Broken && r.Upstream != nil
	}
	return u.UpstreamID, "", !u.Broken && u.Upstream != nil
}

// resolveRules resolves stored rules against a set of upstreams and builds
// their immutable lookup index. A rule whose upstream is missing (deleted, or
// NULLed by the FK) comes back Broken.
func resolveRules(specs []model.UserRule, upstreams map[string]*repo.ResolvedUpstream) ([]ResolvedRule, *ruleIndex) {
	if len(specs) == 0 {
		return nil, nil
	}
	out := make([]ResolvedRule, 0, len(specs))
	for _, s := range specs {
		r := ResolvedRule{Domain: s.Domain}
		if s.UpstreamProxyID != nil {
			r.UpstreamID = *s.UpstreamProxyID
		}
		if up, ok := upstreams[r.UpstreamID]; ok && r.UpstreamID != "" {
			r.Upstream = &up.UpstreamProxy
			r.UpstreamPwd = up.Password
		} else {
			r.Broken = true
		}
		out = append(out, r)
	}
	return out, buildRuleIndex(out)
}

// SwapUserRules replaces username's domain rules: persist (with an audit row)
// first, then swap a new state in where only that user's record changes. The
// user's CancelGroup is kept, so nothing is torn down here; the caller closes
// exactly the connections whose route changed by comparing old and new.
func (c *Core) SwapUserRules(ctx context.Context, username string, specs []model.UserRule) (oldUser, newUser *ResolvedUser, err error) {
	c.mappingChangeMu.Lock()
	defer c.mappingChangeMu.Unlock()

	cur := c.Snapshot()
	if cur == nil {
		return nil, nil, errors.New("routing: state not hydrated")
	}
	oldUser, exists := cur.Users[username]
	if !exists {
		return nil, nil, repo.ErrNotFound
	}
	for _, s := range specs {
		if s.UpstreamProxyID == nil {
			return nil, nil, fmt.Errorf("%w: rule %s has no upstream", ErrUnknownRuleUpstream, s.Domain)
		}
		if _, ok := cur.Upstreams[*s.UpstreamProxyID]; !ok {
			return nil, nil, fmt.Errorf("%w: %s", ErrUnknownRuleUpstream, *s.UpstreamProxyID)
		}
	}

	detail, _ := json.Marshal(map[string]any{"username": username, "rules": len(specs)})
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("begin: %w", err)
	}
	if err := repo.ReplaceUserRules(ctx, tx, username, specs); err != nil {
		_ = tx.Rollback()
		return nil, nil, fmt.Errorf("persist rules: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log (at, actor, action, detail) VALUES (?, 'ui', 'user_rules', ?)`,
		time.Now().UTC(), string(detail),
	); err != nil {
		_ = tx.Rollback()
		return nil, nil, fmt.Errorf("persist audit: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit: %w", err)
	}

	nu := *oldUser
	nu.RuleSpecs = specs
	nu.Rules, nu.ruleIndex = resolveRules(specs, cur.Upstreams)
	newUser = &nu

	newUsers := make(map[string]*ResolvedUser, len(cur.Users))
	for u, ru := range cur.Users {
		newUsers[u] = ru
	}
	newUsers[username] = newUser
	c.Swap(&RoutingState{
		Users:         newUsers,
		Upstreams:     cur.Upstreams,
		ByDisplayName: cur.ByDisplayName,
		UniversalPwd:  cur.UniversalPwd,
		Version:       cur.Version + 1,
		BuiltAt:       time.Now().UTC(),
	})
	return oldUser, newUser, nil
}

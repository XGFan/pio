package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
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

// ErrInvalidRuleDomain is returned by NormalizeRuleDomain for input that is
// not a hostname or IP literal.
var ErrInvalidRuleDomain = errors.New("routing: invalid rule domain")

// ErrDuplicateRuleDomain is returned by ValidateUserRules when two inputs
// normalize to the same domain.
var ErrDuplicateRuleDomain = errors.New("routing: duplicate rule domain")

// ErrMissingRuleUpstream is returned by ValidateUserRules when a rule has a
// nil or empty upstream ID.
var ErrMissingRuleUpstream = errors.New("routing: rule has no upstream")

// ErrUnknownRuleUpstream is returned by SwapUserRules when a rule names an
// upstream the snapshot doesn't have.
var ErrUnknownRuleUpstream = errors.New("routing: rule upstream not found")

// RuleInput is a raw per-domain routing rule submitted by a caller before
// domain normalization and validation.
type RuleInput struct {
	Domain          string
	UpstreamProxyID *string
}

// RuleValidationError describes a rule input that failed validation. Domain is
// the raw input for ErrInvalidRuleDomain, and the normalized domain for
// ErrDuplicateRuleDomain and ErrMissingRuleUpstream.
type RuleValidationError struct {
	Domain string
	Err    error
}

func (e *RuleValidationError) Error() string {
	switch e.Err {
	case ErrInvalidRuleDomain:
		return fmt.Sprintf("invalid rule domain %q", e.Domain)
	case ErrDuplicateRuleDomain:
		return fmt.Sprintf("duplicate rule domain %q", e.Domain)
	case ErrMissingRuleUpstream:
		return fmt.Sprintf("rule %q has no upstream", e.Domain)
	default:
		return fmt.Sprintf("invalid rule %q: %v", e.Domain, e.Err)
	}
}

func (e *RuleValidationError) Unwrap() error { return e.Err }

// ValidateUserRules normalizes each input domain with NormalizeRuleDomain,
// rejects duplicate normalized domains and missing/empty upstream IDs, and
// returns the validated rules ready for SwapUserRules.
func ValidateUserRules(username string, rules []RuleInput) ([]model.UserRule, error) {
	specs := make([]model.UserRule, 0, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		domain, err := NormalizeRuleDomain(rule.Domain)
		if err != nil {
			return nil, &RuleValidationError{Domain: rule.Domain, Err: ErrInvalidRuleDomain}
		}
		if _, dup := seen[domain]; dup {
			return nil, &RuleValidationError{Domain: domain, Err: ErrDuplicateRuleDomain}
		}
		seen[domain] = struct{}{}
		if rule.UpstreamProxyID == nil || *rule.UpstreamProxyID == "" {
			return nil, &RuleValidationError{Domain: domain, Err: ErrMissingRuleUpstream}
		}
		upID := *rule.UpstreamProxyID
		specs = append(specs, model.UserRule{
			Username:        username,
			Domain:          domain,
			UpstreamProxyID: &upID,
		})
	}
	return specs, nil
}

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
	if ip := net.ParseIP(strings.Trim(d, "[]")); ip != nil {
		return ip.String(), nil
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

// TargetHost extracts the lowercase host of a "host:port" (or bare host)
// proxy target, the form rules are matched against.
func TargetHost(target string) string {
	h := target
	if host, _, err := net.SplitHostPort(target); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return strings.ToLower(h)
}

// MatchRule returns the rule that routes host (as given by TargetHost), or
// nil when none matches. A domain rule matches its domain and every subdomain
// of it; an IP rule matches only that IP. The longest matching domain wins, so
// the result never depends on rule order.
func (u *ResolvedUser) MatchRule(host string) *ResolvedRule {
	hostIsIP := net.ParseIP(host) != nil
	var best *ResolvedRule
	for i := range u.Rules {
		r := &u.Rules[i]
		if host != r.Domain && (hostIsIP || !strings.HasSuffix(host, "."+r.Domain)) {
			continue
		}
		if best == nil || len(r.Domain) > len(best.Domain) {
			best = r
		}
	}
	return best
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

// ConnectionRouteChanged reports whether an active connection should be torn
// down under u's current rules. BIND and UDP always take the default route, so
// only HTTP and SOCKS5 connections are affected by domain rule changes. A
// connection is stale when its route is now refused, its upstream changed, or
// it switched between rule and default routing.
func (u *ResolvedUser) ConnectionRouteChanged(protocol, target, upstreamID, rule string) bool {
	if protocol != "http" && protocol != "socks5" {
		return false
	}
	if u == nil {
		return true
	}
	id, newRule, ok := u.RouteFor(TargetHost(target))
	return !ok || id != upstreamID || (newRule == "") != (rule == "")
}

// resolveRules resolves stored rules against a set of upstreams. A rule whose
// upstream is missing (deleted, or NULLed by the FK) comes back Broken.
func resolveRules(specs []model.UserRule, upstreams map[string]*repo.ResolvedUpstream) []ResolvedRule {
	if len(specs) == 0 {
		return nil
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
	return out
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
	nu.Rules = resolveRules(specs, cur.Upstreams)
	newUser = &nu

	newUsers := make(map[string]*ResolvedUser, len(cur.Users))
	maps.Copy(newUsers, cur.Users)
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

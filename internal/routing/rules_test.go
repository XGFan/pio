package routing_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/routing"
)

func TestNormalizeRuleDomain(t *testing.T) {
	accepted := map[string]string{
		"jable.tv":        "jable.tv",
		"+.jable.tv":      "jable.tv",
		"*.jable.tv":      "jable.tv",
		".jable.tv":       "jable.tv",
		" WWW.Jable.TV. ": "www.jable.tv",
		"a_b.example.com": "a_b.example.com",
		"10.1.2.3":        "10.1.2.3",
		"2001:DB8:0::1":   "2001:db8::1",
		"[2001:db8::1]":   "2001:db8::1",
		"localhost":       "localhost",
	}
	for in, want := range accepted {
		got, err := routing.NormalizeRuleDomain(in)
		if err != nil || got != want {
			t.Errorf("NormalizeRuleDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	rejected := []string{
		"", " ", "*", "+.", "a..b", "-a.com", "a-.com", "a.com:443", "http://a.com",
		"a b.com", "a/b", "1.2.3", "例子.com", strings.Repeat("a", 254),
	}
	for _, in := range rejected {
		if got, err := routing.NormalizeRuleDomain(in); !errors.Is(err, routing.ErrInvalidRuleDomain) {
			t.Errorf("NormalizeRuleDomain(%q) = %q, %v; want ErrInvalidRuleDomain", in, got, err)
		}
	}
}

func TestTargetHost(t *testing.T) {
	cases := map[string]string{
		"WWW.Example.com:443": "www.example.com",
		"example.com.:80":     "example.com",
		"example.com":         "example.com",
		"[2001:DB8::1]:443":   "2001:db8::1",
		"10.0.0.1:8080":       "10.0.0.1",
	}
	for in, want := range cases {
		if got := routing.TargetHost(in); got != want {
			t.Errorf("TargetHost(%q) = %q; want %q", in, got, want)
		}
	}
}

func rule(domain, upstreamID string, broken bool) routing.ResolvedRule {
	r := routing.ResolvedRule{Domain: domain, UpstreamID: upstreamID, Broken: broken}
	if !broken {
		r.Upstream = &model.UpstreamProxy{ID: upstreamID}
	}
	return r
}

func TestMatchRule(t *testing.T) {
	u := &routing.ResolvedUser{
		UpstreamID: "def",
		Upstream:   &model.UpstreamProxy{ID: "def"},
		Rules: []routing.ResolvedRule{
			rule("jable.tv", "jp", false),
			rule("cdn.jable.tv", "sg", false),
			rule("1.2.3.4", "ip", false),
			rule("dead.example", "gone", true),
		},
	}
	cases := []struct {
		host, wantRule, wantUp string
		wantOK                 bool
	}{
		{"jable.tv", "jable.tv", "jp", true},
		{"www.jable.tv", "jable.tv", "jp", true},
		{"a.cdn.jable.tv", "cdn.jable.tv", "sg", true}, // longest suffix wins
		{"notjable.tv", "", "def", true},               // look-alike: no match
		{"jable.tv.evil.com", "", "def", true},
		{"1.2.3.4", "1.2.3.4", "ip", true},
		{"11.2.3.4", "", "def", true},
		{"x.dead.example", "dead.example", "gone", false}, // broken rule refuses, no fallback
	}
	for _, c := range cases {
		id, r, ok := u.RouteFor(c.host)
		if r != c.wantRule || id != c.wantUp || ok != c.wantOK {
			t.Errorf("RouteFor(%q) = (%q, %q, %v); want (%q, %q, %v)", c.host, id, r, ok, c.wantUp, c.wantRule, c.wantOK)
		}
	}

	// An IP rule never suffix-matches a longer IP.
	ipUser := &routing.ResolvedUser{Rules: []routing.ResolvedRule{rule("2.3.4", "x", false)}}
	if m := ipUser.MatchRule("1.2.3.4"); m != nil {
		t.Errorf("IP host matched by suffix rule %q", m.Domain)
	}

	// No rule matches and the default mapping is broken → refused.
	broken := &routing.ResolvedUser{Broken: true}
	if _, _, ok := broken.RouteFor("example.com"); ok {
		t.Error("RouteFor on broken default reported ok")
	}
}

func strPtr(s string) *string { return &s }

func TestValidateUserRules(t *testing.T) {
	// Empty input produces an empty non-nil slice.
	empty, err := routing.ValidateUserRules("alice", nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty = (%#v, %v); want non-nil empty slice, nil", empty, err)
	}

	// Valid inputs normalize domains, preserve order, and copy upstream pointers.
	upA := "up-a"
	upB := "up-b"
	got, err := routing.ValidateUserRules("alice", []routing.RuleInput{
		{Domain: "*.Example.COM.", UpstreamProxyID: &upA},
		{Domain: "+.sub.example.com", UpstreamProxyID: &upB},
		{Domain: "[2001:DB8::1]", UpstreamProxyID: &upA},
	})
	if err != nil {
		t.Fatalf("ValidateUserRules valid: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("len(got) = %d, want 3", len(got))
	}
	wantDomains := []string{"example.com", "sub.example.com", "2001:db8::1"}
	wantUpstreams := []string{"up-a", "up-b", "up-a"}
	upA = "mutated"
	for i := range got {
		if got[i].Username != "alice" || got[i].Domain != wantDomains[i] ||
			got[i].UpstreamProxyID == nil || *got[i].UpstreamProxyID != wantUpstreams[i] {
			t.Errorf("got[%d] = %+v, want domain=%q upstream=%q", i, got[i], wantDomains[i], wantUpstreams[i])
		}
	}

	// Validation error cases distinguish error kind and offending domain.
	errCases := []struct {
		name       string
		in         []routing.RuleInput
		wantErr    error
		wantDomain string
	}{
		{
			name:       "invalid domain keeps raw domain",
			in:         []routing.RuleInput{{Domain: "bad domain!", UpstreamProxyID: strPtr("up-a")}},
			wantErr:    routing.ErrInvalidRuleDomain,
			wantDomain: "bad domain!",
		},
		{
			name: "duplicate normalized domain reports normalized domain",
			in: []routing.RuleInput{
				{Domain: "+.Example.COM", UpstreamProxyID: strPtr("up-a")},
				{Domain: "*.example.com.", UpstreamProxyID: strPtr("up-b")},
			},
			wantErr:    routing.ErrDuplicateRuleDomain,
			wantDomain: "example.com",
		},
		{
			name:       "nil upstream reports normalized domain",
			in:         []routing.RuleInput{{Domain: "*.A.COM", UpstreamProxyID: nil}},
			wantErr:    routing.ErrMissingRuleUpstream,
			wantDomain: "a.com",
		},
		{
			name:       "empty upstream reports normalized domain",
			in:         []routing.RuleInput{{Domain: "+.B.COM.", UpstreamProxyID: strPtr("")}},
			wantErr:    routing.ErrMissingRuleUpstream,
			wantDomain: "b.com",
		},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			specs, err := routing.ValidateUserRules("alice", tc.in)
			if err == nil || specs != nil {
				t.Fatalf("got (%v, %v), want nil specs and error", specs, err)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("errors.Is(%v, %v) = false", err, tc.wantErr)
			}
			var verr *routing.RuleValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("expected *RuleValidationError, got %T", err)
			}
			if verr.Domain != tc.wantDomain {
				t.Errorf("verr.Domain = %q, want %q", verr.Domain, tc.wantDomain)
			}
		})
	}
}

func TestConnectionRouteChanged(t *testing.T) {
	u := &routing.ResolvedUser{
		UpstreamID: "def",
		Upstream:   &model.UpstreamProxy{ID: "def"},
		Rules: []routing.ResolvedRule{
			rule("b.com", "up-b", false),
			rule("same.com", "def", false),
			rule("broken.com", "gone", true),
		},
	}

	cases := []struct {
		name                             string
		user                             *routing.ResolvedUser
		protocol, target, upstream, rule string
		want                             bool
	}{
		{"non-http/socks5 udp skipped", u, "socks5-udp", "b.com:443", "def", "", false},
		{"non-http/socks5 bind skipped", u, "socks5-bind", "b.com:443", "def", "", false},
		{"http unchanged default", u, "http", "c.com:443", "def", "", false},
		{"socks5 unchanged rule with subdomain", u, "socks5", "Sub.B.COM:443", "up-b", "b.com", false},
		{"http default to rule upstream change", u, "http", "b.com:443", "def", "", true},
		{"socks5 rule to default upstream change", u, "socks5", "old.com:443", "up-b", "old.com", true},
		{"http rule to different upstream", u, "http", "b.com:443", "up-c", "b.com", true},
		{"same upstream default to rule kind change", u, "http", "same.com:80", "def", "", true},
		{"same upstream rule to default kind change", u, "http", "other.com:80", "def", "other.com", true},
		{"refused by broken rule", u, "http", "x.broken.com:443", "gone", "broken.com", true},
		{"refused by broken default", &routing.ResolvedUser{Broken: true}, "http", "c.com:443", "def", "", true},
		{"nil user refuses http", nil, "http", "c.com:443", "def", "", true},
		{"nil user skips udp", nil, "socks5-udp", "c.com:443", "def", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.user.ConnectionRouteChanged(tc.protocol, tc.target, tc.upstream, tc.rule); got != tc.want {
				t.Errorf("ConnectionRouteChanged(%q, %q, %q, %q) = %v, want %v",
					tc.protocol, tc.target, tc.upstream, tc.rule, got, tc.want)
			}
		})
	}
}

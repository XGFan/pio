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

func TestValidateUserRules(t *testing.T) {
	up, empty := "up-a", ""
	got, err := routing.ValidateUserRules("alice", []model.UserRule{
		{Domain: "*.Example.COM.", UpstreamProxyID: &up},
		{Domain: "[2001:DB8::1]", UpstreamProxyID: &up},
	})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v, %v; want 2 rules", got, err)
	}
	for i, want := range []string{"example.com", "2001:db8::1"} {
		if got[i].Username != "alice" || got[i].Domain != want || *got[i].UpstreamProxyID != up {
			t.Errorf("got[%d] = %+v, want alice %s -> %s", i, got[i], want, up)
		}
	}

	for want, in := range map[string][]model.UserRule{
		`invalid rule domain "bad domain!"`:   {{Domain: "bad domain!", UpstreamProxyID: &up}},
		`duplicate rule domain "example.com"`: {{Domain: "+.Example.COM", UpstreamProxyID: &up}, {Domain: "example.com.", UpstreamProxyID: &up}},
		`rule "a.com" has no upstream`:        {{Domain: "*.A.COM"}},
		`rule "b.com" has no upstream`:        {{Domain: "b.com", UpstreamProxyID: &empty}},
	} {
		if _, err := routing.ValidateUserRules("alice", in); err == nil || err.Error() != want {
			t.Errorf("error = %v, want %s", err, want)
		}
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

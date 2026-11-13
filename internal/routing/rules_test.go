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

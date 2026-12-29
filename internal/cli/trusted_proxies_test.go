package cli

import (
	"net/netip"
	"testing"
)

func TestParseTrustedProxies(t *testing.T) {
	if got, err := parseTrustedProxies(""); err != nil || got != nil {
		t.Fatalf("empty: got %v, %v; want nil, nil", got, err)
	}
	if got, err := parseTrustedProxies("   "); err != nil || got != nil {
		t.Fatalf("whitespace: got %v, %v; want nil, nil", got, err)
	}

	got, err := parseTrustedProxies(" 10.42.0.0/24 , 127.0.0.1 , ::1 , fd00::/8 , 10.42.0.5/24 ")
	if err != nil {
		t.Fatalf("parse valid list: %v", err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.42.0.0/24"),
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fd00::/8"),
		netip.MustParsePrefix("10.42.0.0/24"),
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %v, want %v", i, got[i], want[i])
		}
	}

	for _, bad := range []string{
		"not-an-ip",
		"10.42.0.0/33",
		"10.42.0.0/24,",
		",10.42.0.0/24",
		"10.42.0.0/24, ,127.0.0.1",
		"10.42.0.1:8080",
	} {
		if got, err := parseTrustedProxies(bad); err == nil {
			t.Errorf("parseTrustedProxies(%q) = %v, nil; want error", bad, got)
		}
	}
}

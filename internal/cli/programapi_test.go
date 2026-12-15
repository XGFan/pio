package cli

import "testing"

func TestParseAPIPort(t *testing.T) {
	got, err := parseAPIPort("")
	if err != nil || got != 9091 {
		t.Fatalf("empty = (%d, %v), want (9091, nil)", got, err)
	}
	got, err = parseAPIPort(" 9100 ")
	if err != nil || got != 9100 {
		t.Fatalf("9100 = (%d, %v), want (9100, nil)", got, err)
	}
	for _, bad := range []string{"0", "-1", "65536", "abc"} {
		if _, err := parseAPIPort(bad); err == nil {
			t.Errorf("parseAPIPort(%q) succeeded, want error", bad)
		}
	}
}

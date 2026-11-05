package tunnel

import (
	"net"
	"testing"
)

func TestFixRelayAddr(t *testing.T) {
	public := &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 1080}
	private := &net.TCPAddr{IP: net.ParseIP("192.168.1.5"), Port: 1080}
	cases := []struct {
		name   string
		host   string
		server net.Addr
		want   string
	}{
		{"unspecified v4 → server", "0.0.0.0", public, "203.0.113.9:5000"},
		{"unspecified v6 → server", "::", public, "203.0.113.9:5000"},
		{"loopback → server", "127.0.0.1", public, "203.0.113.9:5000"},
		{"private behind public server → server", "10.0.0.7", public, "203.0.113.9:5000"},
		{"private on a private server is reachable", "192.168.1.6", private, "192.168.1.6:5000"},
		{"public relay kept", "198.51.100.1", public, "198.51.100.1:5000"},
		{"domain kept", "relay.example", public, "relay.example:5000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := fixRelayAddr(tc.host, 5000, tc.server)
			if err != nil || got != tc.want {
				t.Fatalf("fixRelayAddr(%q) = %q, %v; want %q", tc.host, got, err, tc.want)
			}
		})
	}
	if _, err := fixRelayAddr("198.51.100.1", 0, public); err == nil {
		t.Fatal("port 0 must be rejected")
	}
}

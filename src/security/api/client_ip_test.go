package api

import (
	"net/http/httptest"
	"testing"
)

func TestClientIP(t *testing.T) {
	trusted := []string{"10.0.0.0/8", "127.0.0.1"}
	tests := []struct {
		name   string
		remote string
		xff    string
		want   string
	}{
		{"untrusted peer ignores header", "198.51.100.7:5555", "192.0.2.10", "198.51.100.7"},
		{"no header", "10.1.2.3:80", "", "10.1.2.3"},
		{"trusted peer, one hop", "127.0.0.1:80", "203.0.113.5", "203.0.113.5"},
		// The client prepended a forged entry; the proxy appended the real one.
		{"trusted peer, forged left entry", "10.1.2.3:80", "192.0.2.10, 203.0.113.5", "203.0.113.5"},
		{"trusted chain skipped from the right", "10.1.2.3:80", "203.0.113.5, 10.9.9.9", "203.0.113.5"},
		{"all hops trusted", "10.1.2.3:80", "10.4.4.4, 10.9.9.9", "10.4.4.4"},
		{"remote without port", "198.51.100.7", "192.0.2.10", "198.51.100.7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.remote
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}
			if got := ClientIP(r, "X-Forwarded-For", trusted); got != tt.want {
				t.Errorf("ClientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestClientIP_NoHeaderNameUsesPeer(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:80"
	r.Header.Set("X-Forwarded-For", "203.0.113.5")
	if got := ClientIP(r, "", []string{"127.0.0.1"}); got != "127.0.0.1" {
		t.Errorf("got %q", got)
	}
}

func TestIPInList(t *testing.T) {
	list := []string{"192.0.2.10", "10.0.0.0/8", "2001:db8::/32", "not-an-ip"}
	for ip, want := range map[string]bool{
		"192.0.2.10":  true,
		"192.0.2.11":  false,
		"10.200.1.1":  true,
		"11.0.0.1":    false,
		"2001:db8::1": true,
		"2001:db9::1": false,
		"not-an-ip":   true,
		"garbage":     false,
	} {
		if got := IPInList(ip, list); got != want {
			t.Errorf("IPInList(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestIPAllowlist_SpoofedHeaderFromUntrustedPeer(t *testing.T) {
	cfg := DefaultIPAllowlistConfig()
	al := &IPAllowlist{config: cfg}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.7:5555"
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	if got := al.GetClientIP(r); got != "198.51.100.7" {
		t.Errorf("GetClientIP = %q, want the peer", got)
	}
}

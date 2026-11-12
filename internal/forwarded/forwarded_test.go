package forwarded

import (
	"net/http/httptest"
	"testing"
)

func mustParse(t *testing.T, spec string) *Trust {
	t.Helper()
	tr, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestDefaultTrustsPrivateRangesOnly(t *testing.T) {
	tr := mustParse(t, "")
	for addr, want := range map[string]bool{
		"127.0.0.1:1":         true,
		"10.1.2.3:80":         true,
		"172.18.0.5:443":      true, // a Docker bridge
		"192.168.1.10:1":      true,
		"[::1]:80":            true,
		"[fd00::5]:80":        true,
		"[::ffff:10.0.0.1]:1": true, // IPv4-mapped
		"203.0.113.9:1":       false,
		"172.32.0.1:1":        false, // just outside 172.16/12
		"[2001:db8::1]:1":     false,
		"garbage":             false,
	} {
		if got := tr.Contains(addr); got != want {
			t.Errorf("Contains(%q) = %v, want %v", addr, got, want)
		}
	}
	if tr.String() != "private" {
		t.Errorf("String() = %q", tr.String())
	}
}

func TestExplicitListsAndKeywords(t *testing.T) {
	tr := mustParse(t, "198.51.100.7, 2001:db8::/32")
	if !tr.Contains("198.51.100.7:5") || tr.Contains("198.51.100.8:5") {
		t.Error("single address not matched exactly")
	}
	if !tr.Contains("[2001:db8::42]:1") {
		t.Error("IPv6 CIDR not matched")
	}
	if tr.Contains("10.0.0.1:1") {
		t.Error("an explicit list must not include the private ranges")
	}
	if !mustParse(t, "*").Contains("203.0.113.9:1") {
		t.Error("* must trust everyone")
	}
	if mustParse(t, "none").Contains("127.0.0.1:1") {
		t.Error("none must trust nobody")
	}
	if !mustParse(t, "private,198.51.100.7").Contains("198.51.100.7:1") {
		t.Error("keywords must combine with addresses")
	}
	if _, err := Parse("10.0.0.0/33"); err == nil {
		t.Error("an invalid CIDR must be refused")
	}
	if _, err := Parse("caddy"); err == nil {
		t.Error("a hostname must be refused")
	}
}

func TestSanitize(t *testing.T) {
	tr := mustParse(t, "private")
	for remote, keep := range map[string]bool{"172.18.0.2:1": true, "203.0.113.9:1": false} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		for _, h := range spoofable {
			r.Header.Set(h, "x")
		}
		r.Header.Set("Remote-User", "untouched")
		tr.Sanitize(r)
		for _, h := range spoofable {
			if (r.Header.Get(h) != "") != keep {
				t.Errorf("remote %s: %s kept = %v, want %v", remote, h, !keep, keep)
			}
		}
		if r.Header.Get("Remote-User") != "untouched" {
			t.Error("Sanitize must only touch forwarding headers")
		}
	}
	var nilTrust *Trust
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-Proto", "https")
	nilTrust.Sanitize(r)
	if r.Header.Get("X-Forwarded-Proto") != "" {
		t.Error("a nil Trust must trust nobody")
	}
}

func TestClientIP(t *testing.T) {
	tr := mustParse(t, "private")
	for _, tc := range []struct {
		remote, xff, want string
	}{
		{"203.0.113.9:1", "1.2.3.4", "203.0.113.9"},                // untrusted peer: its own address
		{"172.18.0.2:1", "", "172.18.0.2"},                         // trusted peer, no chain
		{"172.18.0.2:1", "198.51.100.1", "198.51.100.1"},           // one proxy
		{"172.18.0.2:1", "6.6.6.6, 198.51.100.1", "198.51.100.1"},  // client-forged left entry ignored
		{"172.18.0.2:1", "198.51.100.1, 10.0.0.3", "198.51.100.1"}, // two trusted hops
		{"172.18.0.2:1", "10.0.0.9, 10.0.0.3", "10.0.0.9"},         // all private: left-most
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := tr.ClientIP(r); got != tc.want {
			t.Errorf("remote %s xff %q: ClientIP = %q, want %q", tc.remote, tc.xff, got, tc.want)
		}
	}
}

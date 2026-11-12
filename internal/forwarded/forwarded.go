// Package forwarded decides whether to believe a request's X-Forwarded-*
// headers.
//
// The gate derives the public origin (redirect URIs, safe-redirect checks), the
// cookie Secure flag and the client address from those headers. They are only
// meaningful when a reverse proxy in front of the gate set them; sent by anyone
// else they are a lie the gate must not repeat. Before 4.0 they were believed
// from every caller, which was safe only because every deployment put the gate
// on a private network behind Caddy.
//
// The rule is applied once, at the edge: Sanitize strips the headers from a
// request whose immediate peer is not a trusted proxy, so everything downstream
// can keep reading them without a trust check of its own.
package forwarded

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Headers removed from a request that did not come through a trusted proxy.
var spoofable = []string{
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
	"X-Real-Ip",
	"Forwarded",
}

// privateRanges is what TRUSTED_PROXIES=private (the default) trusts: loopback,
// RFC 1918, IPv6 unique-local, and their link-local neighbours. A container
// network is always one of these, so the reverse proxy beside the gate is
// trusted with no configuration, while a client reaching the gate directly over
// a public address is not.
var privateRanges = []string{
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
}

// Trust is the parsed TRUSTED_PROXIES setting.
type Trust struct {
	all      bool
	prefixes []netip.Prefix
	spec     string
}

// Parse reads TRUSTED_PROXIES: a comma-separated list of CIDRs or addresses,
// the keyword "private", or "*" for everyone. Empty means "private".
// "none" trusts nobody, so forwarded headers are always ignored.
func Parse(spec string) (*Trust, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = "private"
	}
	t := &Trust{spec: spec}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		switch strings.ToLower(part) {
		case "":
			continue
		case "*":
			t.all = true
			continue
		case "none":
			continue
		case "private":
			for _, r := range privateRanges {
				t.prefixes = append(t.prefixes, netip.MustParsePrefix(r))
			}
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			t.prefixes = append(t.prefixes, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXIES entry %q is not an IP address, a CIDR, \"private\", \"none\" or \"*\"", part)
		}
		t.prefixes = append(t.prefixes, netip.PrefixFrom(a, a.BitLen()))
	}
	return t, nil
}

// String is the setting as configured, for the boot banner.
func (t *Trust) String() string { return t.spec }

// Contains reports whether addr (an IP, with or without a port) is trusted.
func (t *Trust) Contains(addr string) bool {
	if t == nil {
		return false
	}
	if t.all {
		return true
	}
	a, ok := parseAddr(addr)
	if !ok {
		return false
	}
	for _, p := range t.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Sanitize strips every forwarding header from r unless its immediate peer is
// a trusted proxy. Call it before anything reads those headers.
func (t *Trust) Sanitize(r *http.Request) {
	if t.Contains(r.RemoteAddr) {
		return
	}
	for _, h := range spoofable {
		r.Header.Del(h)
	}
}

// ClientIP is the address of the real client: the right-most X-Forwarded-For
// entry that is not itself a trusted proxy, or the peer address when there is
// no trusted chain. Right-most, because every entry left of the first trusted
// hop was written by the client and proves nothing.
func (t *Trust) ClientIP(r *http.Request) string {
	peer := hostOf(r.RemoteAddr)
	if !t.Contains(r.RemoteAddr) {
		return peer
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := strings.TrimSpace(hops[i])
		if h == "" {
			continue
		}
		if !t.Contains(h) {
			return h
		}
		peer = h
	}
	return peer
}

func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(hostOf(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func hostOf(s string) string {
	s = strings.TrimSpace(s)
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

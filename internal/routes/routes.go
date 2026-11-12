// Package routes is the single list of paths the gate serves itself.
//
// Everything AppShield owns lives under one prefix, /AppShield/, so a backend
// loses exactly one path segment to the gate and nothing else. Before 4.0 the
// gate's routes were split across /nhl-auth/ (a name inherited from the
// project's first incarnation), /login and /AppShield/ (the OAuth broker). The
// /nhl-auth/ paths are still answered, through Legacy below, because they are
// a wire contract: they are registered as redirect URIs at identity providers,
// called by other services (session revocation), and linked from deployed
// configuration.
package routes

import "strings"

// Prefix is the gate's namespace. A backend path under it is never reachable.
const Prefix = "/AppShield/"

// Gate routes.
const (
	Health      = "/health"
	Login       = "/AppShield/login" // GET: the password form; POST: its submission
	Logout      = "/AppShield/logout"
	LoggedOut   = "/AppShield/logged-out" // post-logout landing from the identity provider
	RevokeLogin = "/AppShield/sessions/revoke"

	SSOLogin       = "/AppShield/sso/login"
	SSOCallback    = "/AppShield/sso/callback"
	SSOBackchannel = "/AppShield/sso/backchannel-logout"
)

// Broker-owned prefixes, unchanged since 2.x: remote OAuth clients cache these
// URLs in their metadata, so moving them would break every registered client.
var brokerPrefixes = []string{
	"/AppShield/oidc/",
	"/AppShield/interaction/",
	"/AppShield/oauth",
}

// IsBroker reports whether path belongs to the OAuth broker rather than to the
// gate. "/AppShield/oauth" matches itself and anything below it, not
// "/AppShield/oauthx".
func IsBroker(path string) bool {
	for _, p := range brokerPrefixes {
		if strings.HasSuffix(p, "/") {
			if strings.HasPrefix(path, p) {
				return true
			}
			continue
		}
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// LegacyPrefix is the pre-4.0 namespace, kept as a permanent alias.
const LegacyPrefix = "/nhl-auth/"

var legacy = map[string]string{
	"/nhl-auth/login":              Login,
	"/nhl-auth/logout":             Logout,
	"/nhl-auth/logged-out":         LoggedOut,
	"/nhl-auth/sessions/revoke":    RevokeLogin,
	"/nhl-auth/oidc/login":         SSOLogin,
	"/nhl-auth/oidc/callback":      SSOCallback,
	"/nhl-auth/backchannel-logout": SSOBackchannel,
}

// Legacy maps a pre-4.0 gate path to its current one. The second result is
// false for anything that is not a known legacy route.
func Legacy(path string) (string, bool) {
	p, ok := legacy[path]
	return p, ok
}

package routes

import (
	"strings"
	"testing"
)

func TestIsBroker(t *testing.T) {
	for path, want := range map[string]bool{
		"/AppShield/oidc/auth":      true,
		"/AppShield/oidc/token":     true,
		"/AppShield/interaction/ab": true,
		"/AppShield/oauth":          true,
		"/AppShield/oauth/clients":  true,
		"/AppShield/oauthx":         false,
		"/AppShield/login":          false,
		"/AppShield/sso/callback":   false,
	} {
		if got := IsBroker(path); got != want {
			t.Errorf("IsBroker(%q) = %v, want %v", path, got, want)
		}
	}
}

// Every gate route lives under the prefix and none of them collides with the
// broker, or the router would send it to the wrong handler.
func TestGateRoutesAreUnderThePrefixAndNotTheBroker(t *testing.T) {
	for _, p := range []string{Login, Logout, LoggedOut, RevokeLogin, SSOLogin, SSOCallback, SSOBackchannel} {
		if !strings.HasPrefix(p, Prefix) {
			t.Errorf("%s is outside %s", p, Prefix)
		}
		if IsBroker(p) {
			t.Errorf("%s collides with a broker route", p)
		}
	}
}

func TestLegacyTargetsAreGateRoutes(t *testing.T) {
	for old, cur := range legacy {
		if !strings.HasPrefix(old, LegacyPrefix) || !strings.HasPrefix(cur, Prefix) {
			t.Errorf("%s -> %s", old, cur)
		}
	}
	if _, ok := Legacy("/nhl-auth/check"); ok {
		t.Error("an unknown legacy path must not be rewritten")
	}
}

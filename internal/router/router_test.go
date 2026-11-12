package router

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yundera/appshield/internal/config"
	"github.com/yundera/appshield/internal/identity"
)

func cfg(t *testing.T, extra map[string]string) *config.Config {
	t.Helper()
	kv := map[string]string{"BACKEND_HOST": "whoami", "BACKEND_PORT": "80", "LISTEN_PORT": "80"}
	for k, v := range extra {
		kv[k] = v
	}
	c, _, err := config.Load(func(k string) string { return kv[k] }, "myapp")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func named(name string, seen *string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = name
		w.WriteHeader(http.StatusOK)
	})
}

type allowAll struct{ id identity.Identity }

func (a allowAll) Authenticate(http.ResponseWriter, *http.Request, bool) (identity.Identity, bool) {
	return a.id, true
}

type denyAll struct{ called *bool }

func (d denyAll) Authenticate(w http.ResponseWriter, _ *http.Request, _ bool) (identity.Identity, bool) {
	*d.called = true
	w.WriteHeader(http.StatusFound)
	return identity.Identity{}, false
}

func newRouter(t *testing.T, c *config.Config, d Deps) *Router {
	t.Helper()
	d.Cfg = c
	if d.Propagator == nil {
		d.Propagator = &identity.Propagator{Enabled: true}
	}
	return New(d)
}

func TestGateRoutesOutrankBypassRules(t *testing.T) {
	// ALLOWED_PATHS=login is rejected outright by config, so the only way to
	// reach these routes is the gate's own handlers.
	c := cfg(t, map[string]string{"ALLOWED_PATHS": "api,static"})
	rt := newRouter(t, c, Deps{})

	for path, want := range map[string]Kind{
		"/health":              KindHealth,
		"/AppShield/login":     KindGate,
		"/AppShield/sso/login": KindGate,
		"/AppShield/anything":  KindGate, // the whole namespace is reserved
		"/AppShield/oidc/auth": KindGate, // broker off: still reserved, not proxied
		"/nhl-auth/check":      KindGate,
		"/nhl-auth/oidc/login": KindGate,
		"/login":               KindGated, // no longer a gate path since 4.0
		"/api":                 KindBypass,
		"/api/thing":           KindBypass,
		"/static/app.js":       KindBypass,
		"/":                    KindGated,
		"/anything":            KindGated,
		"/apixyz":              KindGated, // not a prefix extension of /api
		"/healthz":             KindGated, // /health is exact
		"/nhl-authorised":      KindGated,
		"/AppShieldx":          KindGated,
	} {
		if got := rt.Match(path); got != want {
			t.Errorf("Match(%q) = %s, want %s", path, got, want)
		}
	}
}

func TestBypassPathMatchingSemantics(t *testing.T) {
	c := cfg(t, map[string]string{"ALLOWED_PATHS": "mcp,web/index.html"})
	rt := newRouter(t, c, Deps{})

	bypass := []string{"/mcp", "/mcp/", "/mcp/tools", "/web/index.html", "/web/index.html/x"}
	gated := []string{"/mcpx", "/mcp2", "/web", "/web/index.htm", "/other"}

	for _, p := range bypass {
		if got := rt.Match(p); got != KindBypass {
			t.Errorf("Match(%q) = %s, want bypass", p, got)
		}
	}
	for _, p := range gated {
		if got := rt.Match(p); got != KindGated {
			t.Errorf("Match(%q) = %s, want gated", p, got)
		}
	}
}

func TestExtensionBypassIsCaseInsensitive(t *testing.T) {
	c := cfg(t, map[string]string{"ALLOWED_EXTENSIONS": "js,css,PNG"})
	rt := newRouter(t, c, Deps{})

	for _, p := range []string{"/app.js", "/deep/style.CSS", "/img/logo.png", "/x.PNG"} {
		if got := rt.Match(p); got != KindBypass {
			t.Errorf("Match(%q) = %s, want bypass", p, got)
		}
	}
	for _, p := range []string{"/app.json", "/jsfile", "/a.js.map"} {
		if got := rt.Match(p); got != KindGated {
			t.Errorf("Match(%q) = %s, want gated", p, got)
		}
	}
}

func TestHashContentPaths(t *testing.T) {
	const hash40 = "/0123456789abcdef0123456789abcdef01234567"

	rt := newRouter(t, cfg(t, nil), Deps{})
	if got := rt.Match(hash40); got != KindGated {
		t.Errorf("without ALLOW_HASH_CONTENT_PATHS, Match = %s, want gated", got)
	}

	rt = newRouter(t, cfg(t, map[string]string{"ALLOW_HASH_CONTENT_PATHS": "true"}), Deps{})
	for _, p := range []string{hash40, hash40 + "/stream.mp4"} {
		if got := rt.Match(p); got != KindBypass {
			t.Errorf("Match(%q) = %s, want bypass", p, got)
		}
	}
	for _, p := range []string{
		"/0123456789abcdef0123456789abcdef0123456",  // 39 chars
		"/0123456789ABCDEF0123456789abcdef01234567", // uppercase is not [a-f0-9]
		"/g123456789abcdef0123456789abcdef01234567", // 'g' is not hex
		// The hash must be a whole path segment. A 40-hex *prefix* of a longer
		// token is not a hash and must not inherit its exemption.
		hash40 + "deadbeef",
		hash40 + "0123456789abcdef0123456789abcdef01234567", // 80 hex chars
		hash40 + "-suffix",
		hash40 + ".wasm",
	} {
		if got := rt.Match(p); got != KindGated {
			t.Errorf("Match(%q) = %s, want gated", p, got)
		}
	}

	// The legitimate stream and download shapes must keep working.
	for _, p := range []string{
		hash40,                // bare hash
		hash40 + "/",          // trailing slash
		hash40 + "/0",         // stock stream route: hash + numeric file index
		hash40 + "/movie.mkv", // download-by-filename
		hash40 + "/0/stream-q-720.m3u8",
	} {
		if got := rt.Match(p); got != KindBypass {
			t.Errorf("Match(%q) = %s, want bypass", p, got)
		}
	}
}

// nginx expressed the protected resource as `^~`, which suppresses regex
// evaluation. A resource protected by OAuth must never be reachable through a
// bypass rule.
func TestOAuthProtectedPathOutranksBypass(t *testing.T) {
	c := cfg(t, map[string]string{
		"OAUTH_RESOURCE":         "https://beacon-x.example.com/mcp",
		"OIDC_REGISTRAR_URL":     "http://auth-registrar:9092",
		"APP_NAME":               "beacon",
		"REDIRECT_HOST_SUFFIXES": "x.example.com",
		"ALLOWED_PATHS":          "mcp",
	})
	var seen string
	rt := newRouter(t, c, Deps{Broker: named("broker", &seen)})

	for _, p := range []string{"/mcp", "/mcp/tools"} {
		if got := rt.Match(p); got != KindGated {
			t.Errorf("Match(%q) = %s, want gated (OAuth-protected beats the bypass)", p, got)
		}
	}
	// A sibling path that merely shares a prefix is still just a bypass.
	if got := rt.Match("/mcpx"); got != KindGated {
		t.Errorf("Match(/mcpx) = %s, want gated", got)
	}
}

func TestBrokerRoutes(t *testing.T) {
	c := cfg(t, map[string]string{
		"OAUTH_RESOURCE":         "https://beacon-x.example.com/mcp",
		"OIDC_REGISTRAR_URL":     "http://auth-registrar:9092",
		"APP_NAME":               "beacon",
		"REDIRECT_HOST_SUFFIXES": "x.example.com",
	})
	var seen string
	rt := newRouter(t, c, Deps{Broker: named("broker", &seen)})

	for _, p := range []string{
		"/.well-known/openid-configuration",
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-protected-resource",
		"/AppShield/oidc/auth",
		"/AppShield/oauth/clients",
	} {
		if got := rt.Match(p); got != KindBroker {
			t.Errorf("Match(%q) = %s, want broker", p, got)
		}
	}

	// Gate routes under /AppShield/ stay the gate's with the broker on.
	for _, p := range []string{"/AppShield/login", "/AppShield/sso/callback", "/AppShield/oauthx"} {
		if got := rt.Match(p); got != KindGate {
			t.Errorf("Match(%q) = %s, want gate", p, got)
		}
	}

	// With the broker disabled the discovery documents are ordinary gated
	// traffic and go to the backend; /AppShield/ stays reserved.
	rt = newRouter(t, cfg(t, nil), Deps{})
	if got := rt.Match("/.well-known/openid-configuration"); got != KindGated {
		t.Errorf("broker disabled: Match(well-known) = %s, want gated", got)
	}
	if got := rt.Match("/AppShield/oidc/auth"); got != KindGate {
		t.Errorf("broker disabled: Match(/AppShield/oidc/auth) = %s, want gate", got)
	}
}

func TestHealthIsUnauthenticated(t *testing.T) {
	called := false
	rt := newRouter(t, cfg(t, nil), Deps{Auth: denyAll{called: &called}})

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest("GET", "/health", nil))

	if rec.Code != http.StatusOK || rec.Body.String() != "OK" {
		t.Errorf("health = %d %q, want 200 OK", rec.Code, rec.Body.String())
	}
	if called {
		t.Error("health must not invoke the authenticator")
	}
}

// The bypass routes are exactly where a spoofing hole would be invisible.
func TestBypassClearsIdentityHeaders(t *testing.T) {
	c := cfg(t, map[string]string{"ALLOWED_PATHS": "api"})
	var got http.Header
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() })
	rt := newRouter(t, c, Deps{Proxy: proxy})

	req := httptest.NewRequest("GET", "/api/thing", nil)
	for _, h := range identity.Managed() {
		req.Header.Set(h, "attacker")
	}
	rt.ServeHTTP(httptest.NewRecorder(), req)

	for _, h := range identity.Managed() {
		if v := got.Get(h); v != "" {
			t.Errorf("bypass route forwarded %s = %q", h, v)
		}
	}
}

// AUTH_MODE=none proxies everything, but must still not let a client forge an
// identity — 2.x got this right and it would be easy to lose.
func TestNoAuthModeStillClearsIdentityHeaders(t *testing.T) {
	var got http.Header
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() })
	rt := newRouter(t, cfg(t, nil), Deps{Proxy: proxy, Auth: nil})

	req := httptest.NewRequest("GET", "/anything", nil)
	req.Header.Set("Remote-User", "admin")
	req.Header.Set("X-AppShield-User", "admin")
	rt.ServeHTTP(httptest.NewRecorder(), req)

	if got.Get("Remote-User") != "" || got.Get("X-AppShield-User") != "" {
		t.Errorf("AUTH_MODE=none forwarded a client-supplied identity: %v", got)
	}
}

func TestGatedRouteAppliesIdentity(t *testing.T) {
	var got http.Header
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() })
	rt := newRouter(t, cfg(t, nil), Deps{
		Proxy: proxy,
		Auth:  allowAll{id: identity.Identity{Method: identity.MethodOIDC, Sub: "s1", User: "alice"}},
	})

	req := httptest.NewRequest("GET", "/private", nil)
	req.Header.Set("Remote-User", "admin") // spoof attempt
	rt.ServeHTTP(httptest.NewRecorder(), req)

	if got.Get("Remote-User") != "alice" {
		t.Errorf("Remote-User = %q, want the gate's answer", got.Get("Remote-User"))
	}
	if got.Get("X-AppShield-Method") != "oidc" {
		t.Errorf("X-AppShield-Method = %q", got.Get("X-AppShield-Method"))
	}
}

func TestDeniedRequestNeverReachesProxy(t *testing.T) {
	proxied := false
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxied = true })
	called := false
	rt := newRouter(t, cfg(t, nil), Deps{Proxy: proxy, Auth: denyAll{called: &called}})

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest("GET", "/private", nil))

	if !called {
		t.Error("authenticator was not consulted")
	}
	if proxied {
		t.Error("a denied request reached the backend")
	}
	if rec.Code != http.StatusFound {
		t.Errorf("status = %d, want the authenticator's 302", rec.Code)
	}
}

func TestRoutesDispatchToTheirHandlers(t *testing.T) {
	c := cfg(t, map[string]string{
		"OAUTH_RESOURCE":         "https://beacon-x.example.com/mcp",
		"OIDC_REGISTRAR_URL":     "http://auth-registrar:9092",
		"APP_NAME":               "beacon",
		"REDIRECT_HOST_SUFFIXES": "x.example.com",
	})
	var seen string
	rt := newRouter(t, c, Deps{
		Gate:   named("gate", &seen),
		Broker: named("broker", &seen),
		Proxy:  named("proxy", &seen),
		Auth:   allowAll{id: identity.Identity{Method: identity.MethodOIDC, Sub: "s"}},
	})

	for path, want := range map[string]string{
		"/login":                                "proxy",
		"/AppShield/login":                      "gate",
		"/nhl-auth/check":                       "gate",
		"/AppShield/oidc/auth":                  "broker",
		"/.well-known/oauth-protected-resource": "broker",
		"/whatever":                             "proxy",
		"/mcp":                                  "proxy",
	} {
		seen = ""
		rt.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
		if seen != want {
			t.Errorf("%s dispatched to %q, want %q", path, seen, want)
		}
	}
}

// The pre-4.0 paths are served in place: same handler, rewritten path, no
// redirect, so an OIDC callback or a POST keeps its method and body.
func TestLegacyPathsAreRewrittenInPlace(t *testing.T) {
	var gotPath, gotMethod string
	gate := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
	})
	rt := newRouter(t, cfg(t, nil), Deps{Gate: gate})

	for old, want := range map[string]string{
		"/nhl-auth/login":              "/AppShield/login",
		"/nhl-auth/logout":             "/AppShield/logout",
		"/nhl-auth/logged-out":         "/AppShield/logged-out",
		"/nhl-auth/sessions/revoke":    "/AppShield/sessions/revoke",
		"/nhl-auth/oidc/login":         "/AppShield/sso/login",
		"/nhl-auth/oidc/callback":      "/AppShield/sso/callback",
		"/nhl-auth/backchannel-logout": "/AppShield/sso/backchannel-logout",
		"/nhl-auth/unknown":            "/nhl-auth/unknown", // reserved, not rewritten
	} {
		gotPath, gotMethod = "", ""
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, httptest.NewRequest("POST", old+"?code=x", nil))
		if gotPath != want || gotMethod != "POST" {
			t.Errorf("%s reached the gate as %s %q, want POST %q", old, gotMethod, gotPath, want)
		}
		if rec.Code >= 300 && rec.Code < 400 {
			t.Errorf("%s answered with a redirect (%d)", old, rec.Code)
		}
	}
}

// Forwarding headers from an untrusted peer never reach anything downstream.
func TestUntrustedForwardingHeadersAreDropped(t *testing.T) {
	var got http.Header
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() })

	for _, tc := range []struct {
		remote  string
		trusted bool
	}{
		{"203.0.113.9:4000", false}, // public address: a client, not a proxy
		{"172.18.0.4:4000", true},   // container network: the reverse proxy
	} {
		rt := newRouter(t, cfg(t, nil), Deps{Proxy: proxy})
		req := httptest.NewRequest("GET", "/x", nil)
		req.RemoteAddr = tc.remote
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", "evil.example")
		req.Header.Set("Forwarded", "for=1.2.3.4")
		rt.ServeHTTP(httptest.NewRecorder(), req)

		kept := got.Get("X-Forwarded-Proto") != "" || got.Get("X-Forwarded-Host") != "" || got.Get("Forwarded") != ""
		if kept != tc.trusted {
			t.Errorf("remote %s: forwarding headers kept = %v, want %v", tc.remote, kept, tc.trusted)
		}
	}
}

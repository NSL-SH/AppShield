package oidcrp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/yundera/appshield/internal/config"
	"github.com/yundera/appshield/internal/session"
)

// newStaticClient builds a client in bring-your-own-credentials mode against
// op, on a public host that is not the container name.
func newStaticClient(t *testing.T, op *fakeOP, extra map[string]string) (*Client, *session.Store, http.Handler) {
	t.Helper()
	kv := map[string]string{
		"BACKEND_HOST":       "whoami",
		"BACKEND_PORT":       "80",
		"LISTEN_PORT":        "80",
		"OIDC_ISSUER_URL":    op.URL,
		"OIDC_CLIENT_ID":     clientID,
		"OIDC_CLIENT_SECRET": "static-secret",
		"PUBLIC_URL":         "https://app.example.com",
	}
	for k, v := range extra {
		kv[k] = v
	}
	cfg, _, err := config.Load(func(k string) string { return kv[k] }, "some-container-id")
	if err != nil {
		t.Fatal(err)
	}
	store := session.Open("", now)
	t.Cleanup(func() { store.Close() })

	c := New(cfg, store, now)
	mux := http.NewServeMux()
	c.RegisterRoutes(mux)
	return c, store, mux
}

func staticRequest(method, target string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Host = "app.example.com"
	r.Header.Set("X-Forwarded-Proto", "https")
	return r
}

func TestStaticClientLogsIn(t *testing.T) {
	op := newFakeOP(t)
	op.idClaims = map[string]any{"preferred_username": "alice", "sid": "sid-1"}
	_, store, mux := newStaticClient(t, op, nil)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, staticRequest("GET", "/AppShield/sso/login?redirect=%2Fdash"))
	if rec.Code != http.StatusFound {
		t.Fatalf("login status = %d: %s", rec.Code, rec.Body.String())
	}
	u, _ := url.Parse(rec.Header().Get("Location"))
	if !strings.HasPrefix(u.String(), op.URL+"/auth") {
		t.Fatalf("Location = %q, want the OP authorization endpoint", u)
	}
	q := u.Query()
	if got := q.Get("client_id"); got != clientID {
		t.Errorf("client_id = %q, want the configured one", got)
	}
	if got := q.Get("redirect_uri"); got != "https://app.example.com/AppShield/sso/callback" {
		t.Errorf("redirect_uri = %q, want PUBLIC_URL + the callback path", got)
	}
	// A provider of your own may reject a scope it does not know.
	if got := q.Get("scope"); got != "openid profile email" {
		t.Errorf("scope = %q, want the static-mode default", got)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, staticRequest("GET", CallbackPath+"?code=c&state="+url.QueryEscape(q.Get("state"))))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/dash" {
		t.Fatalf("callback = %d %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %+v", cookies)
	}
	sess, ok := store.Get(cookies[0].Value)
	if !ok || sess.Claims.User != "alice" || sess.OIDCSid != "sid-1" {
		t.Errorf("session = %+v", sess)
	}
}

// An unrecognised Host never becomes the redirect URI: in static mode the
// provider only knows the URLs the operator registered.
func TestStaticClientRedirectsOnlyToPublicURL(t *testing.T) {
	op := newFakeOP(t)
	_, _, mux := newStaticClient(t, op, nil)

	r := staticRequest("GET", "/AppShield/sso/login")
	r.Host = "attacker.example"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	u, _ := url.Parse(rec.Header().Get("Location"))
	if got := u.Query().Get("redirect_uri"); got != "https://app.example.com/AppShield/sso/callback" {
		t.Errorf("redirect_uri = %q, want the canonical PUBLIC_URL", got)
	}
}

func TestStaticClientPicksTheMatchingPublicURL(t *testing.T) {
	op := newFakeOP(t)
	_, _, mux := newStaticClient(t, op, map[string]string{
		"PUBLIC_URL": "https://app.example.com, https://app.example.org",
	})
	r := staticRequest("GET", "/AppShield/sso/login")
	r.Host = "app.example.org"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	u, _ := url.Parse(rec.Header().Get("Location"))
	if got := u.Query().Get("redirect_uri"); got != "https://app.example.org/AppShield/sso/callback" {
		t.Errorf("redirect_uri = %q, want the origin the request arrived on", got)
	}
}

// A static client whose OP is down answers with the unavailable page and
// recovers on its own once the OP is back.
func TestStaticClientRecoversWhenTheOPComesBack(t *testing.T) {
	op := newFakeOP(t)
	op.down.Store(true)
	c, _, mux := newStaticClient(t, op, nil)
	clk := newTestClock()
	c.now = clk.Now

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, staticRequest("GET", "/AppShield/sso/login"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}

	op.down.Store(false)
	clk.Advance(failureBackoff)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, staticRequest("GET", "/AppShield/sso/login"))
	if rec.Code != http.StatusFound {
		t.Errorf("after recovery status = %d, want 302", rec.Code)
	}
}

func TestConfiguredScopesAreSent(t *testing.T) {
	op := newFakeOP(t)
	_, _, mux := newStaticClient(t, op, map[string]string{"OIDC_SCOPES": "profile,email offline_access"})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, staticRequest("GET", "/AppShield/sso/login"))
	u, _ := url.Parse(rec.Header().Get("Location"))
	// openid is mandatory and is added when missing.
	if got := u.Query().Get("scope"); got != "openid profile email offline_access" {
		t.Errorf("scope = %q", got)
	}
}

func loginWithClaims(t *testing.T, claims map[string]any, extra map[string]string) *session.Session {
	t.Helper()
	op := newFakeOP(t)
	op.idClaims = claims
	_, store, mux := newStaticClient(t, op, extra)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, staticRequest("GET", "/AppShield/sso/login"))
	u, _ := url.Parse(rec.Header().Get("Location"))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, staticRequest("GET", CallbackPath+"?code=c&state="+url.QueryEscape(u.Query().Get("state"))))
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("no session: %d %s", rec.Code, rec.Body.String())
	}
	sess, _ := store.Get(cookies[0].Value)
	return sess
}

func TestCustomUsernameAndGroupsClaims(t *testing.T) {
	sess := loginWithClaims(t, map[string]any{
		"preferred_username": "alice",
		"upn":                "alice@corp.example",
		"realm_access":       map[string]any{"roles": []string{"admin", "dev"}},
	}, map[string]string{
		"OIDC_USERNAME_CLAIM": "upn",
		"OIDC_GROUPS_CLAIM":   "realm_access.roles",
	})
	if sess.Claims.User != "alice@corp.example" {
		t.Errorf("user = %q, want the configured claim", sess.Claims.User)
	}
	if len(sess.Claims.Groups) != 2 || sess.Claims.Groups[0] != "admin" {
		t.Errorf("groups = %v, want the nested claim", sess.Claims.Groups)
	}
}

func TestUsernameClaimFallsBackWhenAbsent(t *testing.T) {
	sess := loginWithClaims(t, map[string]any{"preferred_username": "alice"},
		map[string]string{"OIDC_USERNAME_CLAIM": "upn"})
	if sess.Claims.User != "alice" {
		t.Errorf("user = %q, want the default chain", sess.Claims.User)
	}
}

func TestSingleStringGroupsClaim(t *testing.T) {
	sess := loginWithClaims(t, map[string]any{"role": "admin"}, map[string]string{"OIDC_GROUPS_CLAIM": "role"})
	if len(sess.Claims.Groups) != 1 || sess.Claims.Groups[0] != "admin" {
		t.Errorf("groups = %v", sess.Claims.Groups)
	}
}

// A claim name containing dots (URL-namespaced, as Auth0 emits) is matched
// whole before being treated as a path.
func TestDottedClaimNameMatchedWhole(t *testing.T) {
	sess := loginWithClaims(t, map[string]any{"https://example.com/groups": []string{"ops"}},
		map[string]string{"OIDC_GROUPS_CLAIM": "https://example.com/groups"})
	if len(sess.Claims.Groups) != 1 || sess.Claims.Groups[0] != "ops" {
		t.Errorf("groups = %v", sess.Claims.Groups)
	}
}

// "groups" is not a default scope (a provider may reject it); a mesh gate asks
// for it in OIDC_SCOPES.
func TestGroupsScopeIsOptIn(t *testing.T) {
	op := newFakeOP(t)
	for scopes, want := range map[string]string{
		"":                            "openid profile email",
		"openid,profile,email,groups": "openid profile email groups",
	} {
		_, _, mux := newStaticClient(t, op, map[string]string{"OIDC_SCOPES": scopes})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, staticRequest("GET", "/AppShield/sso/login"))
		u, _ := url.Parse(rec.Header().Get("Location"))
		if got := u.Query().Get("scope"); got != want {
			t.Errorf("OIDC_SCOPES=%q: scope = %q, want %q", scopes, got, want)
		}
	}
}

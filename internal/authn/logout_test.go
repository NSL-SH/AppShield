package authn

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yundera/appshield/internal/config"
	"github.com/yundera/appshield/internal/identity"
	"github.com/yundera/appshield/internal/session"
)

// fakeLogouter stands in for the OIDC relying party: "" means no OP redirect
// (no end_session_endpoint, OP down, or a password session).
type fakeLogouter struct{ url string }

func (f *fakeLogouter) EndSessionURL(*http.Request, *session.Session) string { return f.url }

const upstreamLogout = "https://local-auth.example.com/logout"

func oidcEnv(extra map[string]string) map[string]string {
	kv := map[string]string{
		"OIDC_ISSUER_URL": "https://auth.example.com", "OIDC_CLIENT_ID": "gate", "OIDC_CLIENT_SECRET": "s",
		"PUBLIC_URL": "https://myapp.example.com",
	}
	for k, v := range extra {
		kv[k] = v
	}
	return kv
}

func TestSignOutEndsOnLogoutRedirectURL(t *testing.T) {
	const opLogout = "https://auth.example.com/end?client_id=gate"
	oidcSess := func() *session.Session {
		return &session.Session{Expires: testNow + 10_000, OIDCSub: "u", IDToken: "a.b.c",
			Claims: &session.Claims{Sub: "u"}}
	}

	for _, tc := range []struct {
		name     string
		env      map[string]string
		opURL    string // what the relying party would answer; ignored without OIDC
		path     string
		oidc     bool // session kind
		fetch    map[string]string
		wantCode int
		wantLoc  string
	}{
		{"local logout, no redirect: signed-out page",
			map[string]string{"PASSWORD": "pw"}, "", "/AppShield/logout", false, nil, 200, ""},
		{"local logout, redirect set",
			map[string]string{"PASSWORD": "pw", "LOGOUT_REDIRECT_URL": upstreamLogout}, "", "/AppShield/logout", false, nil, 302, upstreamLogout},
		{"oidc logout, OP redirect wins over LOGOUT_REDIRECT_URL",
			oidcEnv(map[string]string{"LOGOUT_REDIRECT_URL": upstreamLogout}), opLogout, "/AppShield/logout", true, nil, 302, opLogout},
		{"oidc logout, OP unreachable, redirect set",
			oidcEnv(map[string]string{"LOGOUT_REDIRECT_URL": upstreamLogout}), "", "/AppShield/logout", true, nil, 302, upstreamLogout},
		{"oidc logout, OP unreachable, no redirect: page",
			oidcEnv(nil), "", "/AppShield/logout", true, nil, 200, ""},
		{"logged-out, redirect set",
			oidcEnv(map[string]string{"LOGOUT_REDIRECT_URL": upstreamLogout}), opLogout, "/AppShield/logged-out", true, nil, 302, upstreamLogout},
		{"logged-out, no redirect: page",
			oidcEnv(nil), opLogout, "/AppShield/logged-out", true, nil, 200, ""},
		{"top-level cross-site navigation still allowed and redirected",
			map[string]string{"PASSWORD": "pw", "LOGOUT_REDIRECT_URL": upstreamLogout}, "", "/AppShield/logout", false,
			map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "document"}, 302, upstreamLogout},
		{"cross-site sub-resource still refused",
			map[string]string{"PASSWORD": "pw", "LOGOUT_REDIRECT_URL": upstreamLogout}, "", "/AppShield/logout", false,
			map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image"}, 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGate(t, tc.env)
			if g.Cfg.Mode == config.AuthOIDC {
				g.Logout = &fakeLogouter{url: tc.opURL}
			}
			sess := &session.Session{Expires: testNow + 10_000, PasswordHash: g.Cfg.PasswordHash}
			if tc.oidc {
				sess = oidcSess()
			}
			c := withSession(t, g, sess)

			r := httptest.NewRequest("GET", tc.path, nil)
			r.AddCookie(c)
			for k, v := range tc.fetch {
				r.Header.Set(k, v)
			}
			rec := serve(g, r)

			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			if got := rec.Header().Get("Location"); got != tc.wantLoc {
				t.Errorf("Location = %q, want %q", got, tc.wantLoc)
			}
			if tc.wantCode == 403 {
				if g.Sessions.Count() != 1 {
					t.Error("a refused logout still ended the session")
				}
				return
			}
			if g.Sessions.Count() != 0 {
				t.Error("the session survived sign-out")
			}
			// Cookie expiry is unchanged by the redirect: the gate's own cookie
			// and the pre-4.2 name the session arrived under.
			cookies := rec.Result().Cookies()
			names := map[string]bool{}
			for _, ck := range cookies {
				if ck.MaxAge >= 0 {
					t.Errorf("cookie %s not expired", ck.Name)
				}
				names[ck.Name] = true
			}
			if len(cookies) != 2 || !names[session.CookieName] || !names[g.Cfg.CookieName] {
				t.Errorf("cookies = %+v, want both names expired", cookies)
			}
		})
	}
}

// An app whose SSO was turned off restarts without OIDC_*: whatever its OIDC
// sessions were, they no longer let anyone in.
func TestSessionsFollowConfiguredMethods(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		sess func(g *Gate) *session.Session
		want bool
	}{
		{"oidc session after sso turned off", map[string]string{"PASSWORD": "pw"},
			func(*Gate) *session.Session {
				return &session.Session{OIDCSub: "u", Claims: &session.Claims{Sub: "u"}}
			}, false},
		{"5.0 oidc session with oidc still on", oidcEnv(nil),
			func(*Gate) *session.Session { return &session.Session{OIDCSub: "u"} }, true},
		{"oidc session of another client", oidcEnv(nil),
			func(*Gate) *session.Session {
				return &session.Session{OIDCSub: "u", OIDCIssuer: "https://auth.example.com", OIDCClientID: "old"}
			}, false},
		{"oidc session of the configured client", oidcEnv(nil),
			func(*Gate) *session.Session {
				return &session.Session{OIDCSub: "u", OIDCIssuer: "https://auth.example.com", OIDCClientID: "gate"}
			}, true},
		{"password session on an oidc-only gate", oidcEnv(nil),
			func(*Gate) *session.Session { return &session.Session{PasswordHash: "x"} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGate(t, tc.env)
			sess := tc.sess(g)
			sess.Expires = testNow + 10_000
			c := withSession(t, g, sess)
			r := httptest.NewRequest("GET", "/", nil)
			r.AddCookie(c)
			id, ok := g.Authenticate(httptest.NewRecorder(), r, false)
			if ok != tc.want {
				t.Fatalf("Authenticate ok = %v, want %v", ok, tc.want)
			}
			if ok && id.Method != identity.MethodOIDC {
				t.Errorf("method = %q", id.Method)
			}
			if !ok && g.Sessions.Count() != 0 {
				t.Error("a session of a method no longer configured was kept")
			}
		})
	}
}

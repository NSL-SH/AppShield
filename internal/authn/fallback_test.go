package authn

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yundera/appshield/internal/session"
)

type fakeSSO struct{ up bool }

func (f *fakeSSO) Available(*http.Request) bool { return f.up }

func fallbackGate(t *testing.T, sso *fakeSSO) *Gate {
	g := newGate(t, map[string]string{
		"OIDC_ISSUER_URL": "https://auth.example.com", "OIDC_CLIENT_ID": "gate", "OIDC_CLIENT_SECRET": "s", "PUBLIC_URL": "https://myapp.example.com",
		"USER":     "admin",
		"PASSWORD": "pw",
	})
	g.SSO = sso
	return g
}

func serve(g *Gate, r *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	g.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	return rec
}

func postPassword(g *Gate, pw string) *httptest.ResponseRecorder {
	form := url.Values{"username": {"admin"}, "password": {pw}, "redirect": {"/dash"}}
	r := httptest.NewRequest("POST", "/AppShield/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Forwarded-Proto", "https")
	return serve(g, r)
}

// While SSO works, the password is not a way in: the form is not even shown.
func TestFallbackPasswordRefusedWhileSSOWorks(t *testing.T) {
	g := fallbackGate(t, &fakeSSO{up: true})

	rec := serve(g, httptest.NewRequest("GET", "/AppShield/login?redirect=%2Fdash", nil))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/AppShield/sso/login") {
		t.Errorf("GET form = %d %q, want a bounce to SSO", rec.Code, rec.Header().Get("Location"))
	}

	started := time.Now()
	rec = postPassword(g, "pw")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/AppShield/sso/login?redirect=%2Fdash" {
		t.Errorf("POST = %d %q, want a bounce to SSO keeping the target", rec.Code, rec.Header().Get("Location"))
	}
	if len(rec.Result().Cookies()) != 0 || g.Sessions.Count() != 0 {
		t.Error("a correct password created a session while SSO was available")
	}
	if time.Since(started) > time.Second {
		t.Error("the bounce must not pay the failed-login delay")
	}
}

func TestFallbackPasswordWorksWhileSSOIsDown(t *testing.T) {
	g := fallbackGate(t, &fakeSSO{up: false})

	rec := serve(g, httptest.NewRequest("GET", "/AppShield/login?redirect=%2Fdash", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `action="/AppShield/login"`) {
		t.Fatalf("GET form = %d, want the password form", rec.Code)
	}

	rec = postPassword(g, "pw")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/dash" {
		t.Fatalf("POST = %d %q, want a login", rec.Code, rec.Header().Get("Location"))
	}
	c := rec.Result().Cookies()
	if len(c) != 1 || c[0].MaxAge != int((12*time.Hour)/time.Second) {
		t.Fatalf("cookie = %+v, want a 12h break-glass session", c)
	}
	sess, ok := g.Sessions.Get(c[0].Value)
	if !ok || sess.Expires != now().Add(12*time.Hour).UnixMilli() {
		t.Errorf("session = %+v, want it to expire in 12h", sess)
	}

	// The session authenticates as the password user, even once SSO is back.
	g.SSO = &fakeSSO{up: true}
	r := httptest.NewRequest("GET", "/private", nil)
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: c[0].Value})
	id, ok := g.Authenticate(httptest.NewRecorder(), r, false)
	if !ok || id.Method != "password" || id.User != "admin" {
		t.Errorf("identity = %+v ok=%v", id, ok)
	}
}

func TestFallbackWrongPasswordIsRejected(t *testing.T) {
	g := fallbackGate(t, &fakeSSO{up: false})
	rec := postPassword(g, "nope")
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/AppShield/login?error=1") {
		t.Errorf("Location = %q", loc)
	}
	if g.Sessions.Count() != 0 {
		t.Error("a wrong password created a session")
	}
}

// OIDC without a password has no fallback at all.
func TestOIDCWithoutPasswordHasNoFallback(t *testing.T) {
	g := newGate(t, map[string]string{"OIDC_ISSUER_URL": "https://auth.example.com", "OIDC_CLIENT_ID": "gate", "OIDC_CLIENT_SECRET": "s", "PUBLIC_URL": "https://myapp.example.com"})
	g.SSO = &fakeSSO{up: false}
	rec := serve(g, httptest.NewRequest("GET", "/AppShield/login", nil))
	if rec.Code != http.StatusFound {
		t.Errorf("GET form = %d, want a bounce to SSO", rec.Code)
	}
	rec = postPassword(g, "")
	if len(rec.Result().Cookies()) != 0 || g.Sessions.Count() != 0 {
		t.Error("an empty password opened a session")
	}
}

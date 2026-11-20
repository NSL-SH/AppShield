package authn

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yundera/appshield/internal/config"
	"github.com/yundera/appshield/internal/session"
)

// Two gates on one host and different ports (Maison's ports mode). Browsers
// key cookies by host only, so both gates' cookies reach both gates. Before
// 4.2 they shared one name and the second login overwrote the first.
func TestGatesOnOneHostKeepSeparateSessions(t *testing.T) {
	mk := func(app string) *Gate {
		kv := map[string]string{"BACKEND_HOST": "b", "BACKEND_PORT": "80", "LISTEN_PORT": "80", "PASSWORD": "pw-" + app}
		cfg, _, err := config.Load(func(k string) string { return kv[k] }, app)
		if err != nil {
			t.Fatal(err)
		}
		st := session.Open("", now)
		t.Cleanup(func() { st.Close() })
		return New(Deps{Cfg: cfg, Sessions: st})
	}
	a, b := mk("app-a"), mk("app-b")
	if a.Cfg.CookieName == b.Cfg.CookieName {
		t.Fatalf("both gates write %s", a.Cfg.CookieName)
	}

	// The browser's jar for the host: one cookie per name.
	jar := map[string]*http.Cookie{}
	for _, g := range []*Gate{a, b} {
		c := sessionCookie(t, login(t, g, "admin", "pw-"+g.Cfg.AppName))
		jar[c.Name] = c
	}
	if len(jar) != 2 {
		t.Fatalf("jar = %v, want two cookies", jar)
	}
	for _, g := range []*Gate{a, b} {
		r := httptest.NewRequest("GET", "/", nil)
		for _, c := range jar {
			r.AddCookie(c)
		}
		if _, ok := g.Authenticate(httptest.NewRecorder(), r, false); !ok {
			t.Errorf("%s lost its session to the other gate", g.Cfg.AppName)
		}
	}
}

// A 4.1 session cookie (the old fixed name) still signs the user in after the
// upgrade, so nobody is logged out by it.
func TestPre42CookieStillAccepted(t *testing.T) {
	g := credGate(t)
	c := withSession(t, g, &session.Session{Expires: testNow + 10_000, PasswordHash: g.Cfg.PasswordHash})
	if c.Name != session.CookieName {
		t.Fatalf("helper uses %s", c.Name)
	}
	if _, ok := authAs(g, c); !ok {
		t.Error("a pre-4.2 cookie was refused")
	}
}

func TestSessionCookieNameOverride(t *testing.T) {
	g := newGate(t, map[string]string{"PASSWORD": "pw", "SESSION_COOKIE_NAME": "my_cookie"})
	if g.Cfg.CookieName != "my_cookie" {
		t.Fatalf("CookieName = %s", g.Cfg.CookieName)
	}
	c := sessionCookie2(t, login(t, g, "admin", "pw"), "my_cookie")
	if _, ok := authAs(g, c); !ok {
		t.Error("the overridden cookie name is not read back")
	}
}

func sessionCookie2(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s cookie in %v", name, rec.Result().Cookies())
	return nil
}

package authn

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/yundera/appshield/internal/identity"
	"github.com/yundera/appshield/internal/session"
	"github.com/yundera/appshield/internal/users"
)

func htpasswdLine(t *testing.T, user, pass string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return user + ":" + string(h) + "\n"
}

// usersGate is a password-mode gate backed by a USERS_FILE, plus a clock the
// test can move so the file's reload interval passes.
func usersGate(t *testing.T, content string, extra map[string]string) (*Gate, string, *time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"USERS_FILE": path}
	for k, v := range extra {
		env[k] = v
	}
	g := newGate(t, env)
	clock := time.UnixMilli(testNow)
	f, err := users.Load(path, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	g.Users = f
	return g, path, &clock
}

func login(t *testing.T, g *Gate, user, pass string) *httptest.ResponseRecorder {
	t.Helper()
	return postLogin(t, g, url.Values{"username": {user}, "password": {pass}, "redirect": {"/"}}, false)
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, session.CookieName) && c.Value != "" {
			return c
		}
	}
	t.Fatalf("no session cookie in %v (Location %q)", rec.Result().Cookies(), rec.Header().Get("Location"))
	return nil
}

func authAs(g *Gate, c *http.Cookie) (identity.Identity, bool) {
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c)
	return g.Authenticate(httptest.NewRecorder(), r, false)
}

func TestUsersFileLoginEachUserHasOwnIdentity(t *testing.T) {
	g, _, _ := usersGate(t, htpasswdLine(t, "alice", "a-pw")+htpasswdLine(t, "bob", "b-pw"), nil)

	for _, u := range []struct{ user, pass string }{{"alice", "a-pw"}, {"bob", "b-pw"}} {
		c := sessionCookie(t, login(t, g, u.user, u.pass))
		id, ok := authAs(g, c)
		if !ok || id.User != u.user || id.Method != identity.MethodPassword {
			t.Errorf("%s: identity = %+v, ok = %v", u.user, id, ok)
		}
	}
}

func TestUsersFileWrongPasswordRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the failed-login delay")
	}
	g, _, _ := usersGate(t, htpasswdLine(t, "alice", "a-pw"), nil)
	rec := login(t, g, "alice", "nope")
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "error=1") {
		t.Errorf("Location = %q, want the form with an error", loc)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("a failed login set a cookie")
	}
}

func TestUsersFileChangeEndsThatUsersSessions(t *testing.T) {
	g, path, clock := usersGate(t, htpasswdLine(t, "alice", "a-pw")+htpasswdLine(t, "bob", "b-pw"), nil)
	alice := sessionCookie(t, login(t, g, "alice", "a-pw"))
	bob := sessionCookie(t, login(t, g, "bob", "b-pw"))

	// alice's password changes; bob's entry is untouched. Move the file's mtime
	// and the clock so the reload is not skipped by either check.
	content := htpasswdLine(t, "alice", "new-pw") + mustRead(t, path)[strings.Index(mustRead(t, path), "bob:"):]
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(path, future, future)
	*clock = clock.Add(5 * time.Second)

	if _, ok := authAs(g, alice); ok {
		t.Error("alice's session survived her password change")
	}
	if id, ok := authAs(g, bob); !ok || id.User != "bob" {
		t.Errorf("bob was signed out by alice's change: %+v %v", id, ok)
	}
}

func TestUsersFileRemovedUserIsSignedOut(t *testing.T) {
	g, path, clock := usersGate(t, htpasswdLine(t, "alice", "a-pw")+htpasswdLine(t, "bob", "b-pw"), nil)
	alice := sessionCookie(t, login(t, g, "alice", "a-pw"))

	if err := os.WriteFile(path, []byte(htpasswdLine(t, "bob", "b-pw")), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(path, future, future)
	*clock = clock.Add(5 * time.Second)

	if _, ok := authAs(g, alice); ok {
		t.Error("a removed user kept their session")
	}
}

func TestUsersFileAlongsidePassword(t *testing.T) {
	g, _, _ := usersGate(t, htpasswdLine(t, "alice", "a-pw"), map[string]string{"PASSWORD": "admin-pw"})

	admin := sessionCookie(t, login(t, g, "admin", "admin-pw"))
	if id, ok := authAs(g, admin); !ok || id.User != "admin" {
		t.Errorf("PASSWORD user: %+v %v", id, ok)
	}
	alice := sessionCookie(t, login(t, g, "alice", "a-pw"))
	if id, ok := authAs(g, alice); !ok || id.User != "alice" {
		t.Errorf("file user: %+v %v", id, ok)
	}
}

func TestUsersFileCannotShadowPasswordUser(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the failed-login delay")
	}
	g, _, _ := usersGate(t, htpasswdLine(t, "admin", "file-pw"), map[string]string{"PASSWORD": "env-pw"})
	rec := login(t, g, "admin", "file-pw")
	if len(rec.Result().Cookies()) != 0 {
		t.Error("a USERS_FILE entry named like USER became a second password for it")
	}
}

func TestRevokeByUserCoversUsersFileSessions(t *testing.T) {
	g, _, _ := usersGate(t, htpasswdLine(t, "alice", "a-pw")+htpasswdLine(t, "bob", "b-pw"), nil)
	alice := sessionCookie(t, login(t, g, "alice", "a-pw"))
	bob := sessionCookie(t, login(t, g, "bob", "b-pw"))

	n := g.Sessions.Revoke(func(_ string, s *session.Session) bool { return s.User == "alice" })
	if n != 1 {
		t.Fatalf("revoked %d, want 1", n)
	}
	if _, ok := authAs(g, alice); ok {
		t.Error("alice survived")
	}
	if _, ok := authAs(g, bob); !ok {
		t.Error("bob was revoked too")
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

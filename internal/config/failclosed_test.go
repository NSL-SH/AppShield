package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuthModeValidation(t *testing.T) {
	if _, _, err := Load(env(base(map[string]string{"AUTH_MODE": "open"})), "myapp"); err == nil {
		t.Error("an unknown AUTH_MODE must be refused")
	}
	for name, extra := range map[string]map[string]string{
		"with oidc":     {"OIDC_ISSUER_URL": "https://auth.example.com", "OIDC_CLIENT_ID": "gate", "OIDC_CLIENT_SECRET": "s", "PUBLIC_URL": "https://myapp.example.com"},
		"with password": {"PASSWORD": "pw"},
	} {
		extra["AUTH_MODE"] = "none"
		_, _, err := Load(env(base(extra)), "myapp")
		if err == nil || !strings.Contains(err.Error(), "contradicts") {
			t.Errorf("%s: err = %v, want a contradiction", name, err)
		}
	}
	c, warns := load(t, base(map[string]string{"AUTH_MODE": "None"}))
	if c.Mode != AuthNone || c.PasswordFile != "" || !hasWarn(warns, "AUTH_MODE=none") {
		t.Errorf("explicit none: Mode=%q PasswordFile=%q warns=%v", c.Mode, c.PasswordFile, warns)
	}
}

// A store compose interpolates OIDC_* from the platform. Where the platform
// has no SSO they come out empty, and the gate must close, not open.
func TestEmptyOIDCFailsClosed(t *testing.T) {
	c, _ := load(t, base(map[string]string{
		"OIDC_ISSUER_URL": "", "OIDC_CLIENT_ID": "", "OIDC_CLIENT_SECRET": "", "OIDC_REGISTRAR_URL": "",
		"SESSIONS_FILE": "/srv/x/sessions.json",
	}))
	if c.Mode != AuthCredentials || c.PasswordFile != "/srv/x/password" {
		t.Errorf("Mode=%q PasswordFile=%q, want a generated password next to the sessions", c.Mode, c.PasswordFile)
	}
}

func TestEnsurePasswordGeneratesOnceAndReuses(t *testing.T) {
	dir := t.TempDir()
	c, _ := load(t, base(map[string]string{"SESSIONS_FILE": filepath.Join(dir, "sessions.json")}))

	created, err := c.EnsurePassword()
	if err != nil || !created {
		t.Fatalf("first boot: created=%v err=%v", created, err)
	}
	first := c.Password
	if len(first) < 20 || c.PasswordHash == "" {
		t.Fatalf("password %q is too weak or unbound", first)
	}
	if fi, err := os.Stat(c.PasswordFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("password file mode = %v (%v), want 0600", fi.Mode().Perm(), err)
	}

	c2, _ := load(t, base(map[string]string{"SESSIONS_FILE": filepath.Join(dir, "sessions.json")}))
	created, err = c2.EnsurePassword()
	if err != nil || created || c2.Password != first || c2.PasswordHash != c.PasswordHash {
		t.Errorf("second boot: created=%v err=%v same=%v — the password must survive a restart", created, err, c2.Password == first)
	}

	// Nothing to do when a password was configured.
	c3, _ := load(t, base(map[string]string{"PASSWORD": "pw"}))
	if created, err := c3.EnsurePassword(); created || err != nil || c3.Password != "pw" {
		t.Errorf("configured password: created=%v err=%v pw=%q", created, err, c3.Password)
	}
}

func TestEnsurePasswordUnwritable(t *testing.T) {
	c, _ := load(t, base(map[string]string{"SESSIONS_FILE": "/nonexistent-dir/sessions.json"}))
	if _, err := c.EnsurePassword(); err == nil || !strings.Contains(err.Error(), "set PASSWORD") {
		t.Errorf("err = %v, want a refusal that says how to fix it", err)
	}
}

func TestPasswordFileAndUserDefault(t *testing.T) {
	old := readFile
	t.Cleanup(func() { readFile = old })
	readFile = func(string) ([]byte, error) { return []byte("from-file\n"), nil }

	c, _ := load(t, base(map[string]string{"PASSWORD_FILE": "/run/secrets/pw"}))
	if c.Mode != AuthCredentials || c.Password != "from-file" || c.Username != "admin" {
		t.Errorf("Mode=%q Password=%q Username=%q", c.Mode, c.Password, c.Username)
	}
	// PASSWORD itself is verbatim: trimming it would log every session out.
	c, _ = load(t, base(map[string]string{"PASSWORD": " spaced "}))
	if c.Password != " spaced " {
		t.Errorf("PASSWORD = %q, want it untouched", c.Password)
	}
	c, _ = load(t, base(map[string]string{
		"OIDC_ISSUER_URL": "https://auth.example.com", "OIDC_CLIENT_ID": "gate", "OIDC_CLIENT_SECRET": "s", "PUBLIC_URL": "https://myapp.example.com", "PASSWORD": "pw", "FALLBACK_SESSION_HOURS": "2",
	}))
	if c.FallbackSessionDuration != 2*time.Hour {
		t.Errorf("FallbackSessionDuration = %s", c.FallbackSessionDuration)
	}
}

func TestUsersFileIsPasswordModeAndFallback(t *testing.T) {
	c, _ := load(t, base(map[string]string{"USERS_FILE": "/run/secrets/users"}))
	if c.Mode != AuthCredentials || c.PasswordFile != "" {
		t.Errorf("Mode=%q PasswordFile=%q: USERS_FILE alone is password mode, nothing generated", c.Mode, c.PasswordFile)
	}
	c, _ = load(t, base(map[string]string{"USERS_FILE": "/run/secrets/users", "OIDC_ISSUER_URL": "https://auth.example.com", "OIDC_CLIENT_ID": "gate", "OIDC_CLIENT_SECRET": "s", "PUBLIC_URL": "https://myapp.example.com"}))
	if c.Mode != AuthOIDC || !c.PasswordFallback {
		t.Errorf("Mode=%q fallback=%v: with OIDC the file is the break-glass fallback", c.Mode, c.PasswordFallback)
	}
	if _, _, err := Load(env(base(map[string]string{"USERS_FILE": "/x", "AUTH_MODE": "none"})), "myapp"); err == nil {
		t.Error("USERS_FILE with AUTH_MODE=none must be refused")
	}
}

func TestCookieName(t *testing.T) {
	a, _ := load(t, base(map[string]string{"PASSWORD": "pw"}))
	b, _, _ := Load(env(base(map[string]string{"PASSWORD": "pw"})), "otherapp")
	if a.CookieName == b.CookieName || !strings.HasPrefix(a.CookieName, "appshield_session_") {
		t.Errorf("names %q / %q, want distinct appshield_session_* per app", a.CookieName, b.CookieName)
	}
	if _, _, err := Load(env(base(map[string]string{"SESSION_COOKIE_NAME": "bad name;"})), "myapp"); err == nil {
		t.Error("an invalid SESSION_COOKIE_NAME was accepted")
	}
}

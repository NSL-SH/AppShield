package config

import (
	"errors"
	"strings"
	"testing"
)

func static(extra map[string]string) map[string]string {
	kv := map[string]string{
		"OIDC_ISSUER_URL":    "https://id.example.com/realms/main/",
		"OIDC_CLIENT_ID":     "app",
		"OIDC_CLIENT_SECRET": "s3cret",
		"PUBLIC_URL":         "https://app.example.com",
	}
	for k, v := range extra {
		kv[k] = v
	}
	return base(kv)
}

func TestStaticOIDC(t *testing.T) {
	c, _ := load(t, static(nil))
	if c.Mode != AuthOIDC {
		t.Fatalf("Mode=%q", c.Mode)
	}
	if c.IssuerURL != "https://id.example.com/realms/main" {
		t.Errorf("IssuerURL = %q, want the trailing slash trimmed", c.IssuerURL)
	}
	if c.ClientID != "app" || c.ClientSecret != "s3cret" {
		t.Errorf("client = %q/%q", c.ClientID, c.ClientSecret)
	}
	if c.CanonicalOrigin != "https://app.example.com" || len(c.AllowedOrigins) != 1 {
		t.Errorf("origins = %v canonical %q", c.AllowedOrigins, c.CanonicalOrigin)
	}
	if strings.Join(c.Scopes, " ") != "openid profile email" {
		t.Errorf("Scopes = %v", c.Scopes)
	}
	if c.GroupsClaim != "groups" || c.UsernameClaim != "" {
		t.Errorf("claims = %q / %q", c.UsernameClaim, c.GroupsClaim)
	}
}

func TestStaticOIDCRefusesIncompleteConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		drop, want string
	}{
		"no client id":  {"OIDC_CLIENT_ID", "OIDC_CLIENT_ID"},
		"no secret":     {"OIDC_CLIENT_SECRET", "OIDC_CLIENT_SECRET"},
		"no public url": {"PUBLIC_URL", "PUBLIC_URL"},
	} {
		kv := static(nil)
		delete(kv, tc.drop)
		_, _, err := Load(env(kv), "myapp")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want a refusal naming %s", name, err, tc.want)
		}
	}
	if _, _, err := Load(env(static(map[string]string{"OIDC_ISSUER_URL": "id.example.com"})), "myapp"); err == nil {
		t.Error("a relative issuer must be refused")
	}
	if _, _, err := Load(env(static(map[string]string{"OIDC_INTERNAL_ISSUER_URL": "dex:5556"})), "myapp"); err == nil {
		t.Error("a relative internal issuer must be refused")
	}
}

func TestClientSecretFile(t *testing.T) {
	old := readFile
	t.Cleanup(func() { readFile = old })
	readFile = func(name string) ([]byte, error) {
		if name == "/run/secrets/oidc" {
			return []byte("from-file\n"), nil
		}
		return nil, errors.New("no such file")
	}

	kv := static(nil)
	delete(kv, "OIDC_CLIENT_SECRET")
	kv["OIDC_CLIENT_SECRET_FILE"] = "/run/secrets/oidc"
	c, _ := load(t, kv)
	if c.ClientSecret != "from-file" {
		t.Errorf("ClientSecret = %q, want the file content trimmed", c.ClientSecret)
	}

	kv["OIDC_CLIENT_SECRET_FILE"] = "/missing"
	if _, _, err := Load(env(kv), "myapp"); err == nil {
		t.Error("an unreadable secret file must refuse the boot")
	}
	if _, _, err := Load(env(static(map[string]string{"OIDC_CLIENT_SECRET_FILE": "/run/secrets/oidc"})), "myapp"); err == nil {
		t.Error("setting both the secret and its file must be refused")
	}
}

func TestPublicURL(t *testing.T) {
	c, _ := load(t, base(map[string]string{
		"PUBLIC_URL": "HTTPS://App.Example.com/, http://localhost:8080, https://app.example.com",
		"APP_NAME":   "ignored",
	}))
	want := []string{"https://app.example.com", "http://localhost:8080"}
	if strings.Join(c.AllowedOrigins, ",") != strings.Join(want, ",") {
		t.Errorf("AllowedOrigins = %v, want %v (normalised, deduplicated)", c.AllowedOrigins, want)
	}
	if c.CanonicalOrigin != "https://app.example.com" {
		t.Errorf("CanonicalOrigin = %q", c.CanonicalOrigin)
	}
	for _, bad := range []string{"app.example.com", "https://app.example.com/sub", "ftp://x", "https://u:p@x.com", "https://x.com/?a=1"} {
		if _, _, err := Load(env(base(map[string]string{"PUBLIC_URL": bad})), "myapp"); err == nil {
			t.Errorf("PUBLIC_URL=%q must be refused", bad)
		}
	}
}

func TestTrustedProxies(t *testing.T) {
	c, _ := load(t, base(nil))
	if c.TrustedProxies.String() != "private" || !c.TrustedProxies.Contains("172.18.0.2:1") {
		t.Errorf("default trust = %s", c.TrustedProxies)
	}
	if _, _, err := Load(env(base(map[string]string{"TRUSTED_PROXIES": "caddy"})), "myapp"); err == nil {
		t.Error("an invalid TRUSTED_PROXIES entry must refuse the boot")
	}
}

func TestRequiredGroupsWithoutGroupsScopeWarns(t *testing.T) {
	_, warns := load(t, static(map[string]string{"OIDC_REQUIRED_GROUPS": "admins"}))
	if !hasWarn(warns, "does not request \"groups\"") {
		t.Errorf("warns = %v", warns)
	}
	_, warns = load(t, static(map[string]string{"OIDC_REQUIRED_GROUPS": "admins", "OIDC_GROUPS_CLAIM": "roles"}))
	if hasWarn(warns, "does not request") {
		t.Error("a custom groups claim must not trigger the scope warning")
	}
}

// A gate still configured for registrar mode refuses to boot and says what to
// set instead. An empty value (a 4.x listing on a box without SSO) is ignored.
func TestRegistrarURLRefusesTheBoot(t *testing.T) {
	_, _, err := Load(env(base(map[string]string{"OIDC_REGISTRAR_URL": "http://auth-registrar:9092"})), "myapp")
	if err == nil {
		t.Fatal("OIDC_REGISTRAR_URL must refuse the boot")
	}
	for _, want := range []string{"removed in AppShield 5.0", "OIDC_ISSUER_URL", "OIDC_CLIENT_ID",
		"OIDC_CLIENT_SECRET", "PUBLIC_URL", "/AppShield/sso/callback", "docs/upgrading.md"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not mention %q: %v", want, err)
		}
	}
	// Also alongside a complete static configuration: the operator has not
	// finished migrating, and should be told so.
	if _, _, err := Load(env(static(map[string]string{"OIDC_REGISTRAR_URL": "http://reg:9092"})), "myapp"); err == nil {
		t.Error("OIDC_REGISTRAR_URL beside a static client must refuse the boot too")
	}
	c, _ := load(t, base(map[string]string{"OIDC_REGISTRAR_URL": "  "}))
	if c.Mode != AuthCredentials || c.PasswordFile == "" {
		t.Errorf("an empty OIDC_REGISTRAR_URL: Mode=%q, want the generated password", c.Mode)
	}
}

func TestRedirectHostSuffixesOnlyWarns(t *testing.T) {
	c, warns := load(t, base(map[string]string{"APP_NAME": "beacon", "REDIRECT_HOST_SUFFIXES": "example.com"}))
	if len(c.AllowedOrigins) != 0 {
		t.Errorf("AllowedOrigins = %v, want none: hosts come from PUBLIC_URL only", c.AllowedOrigins)
	}
	if !hasWarn(warns, "REDIRECT_HOST_SUFFIXES is set but ignored") {
		t.Errorf("warns = %v", warns)
	}
}

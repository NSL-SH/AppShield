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
	if c.Mode != AuthOIDC || c.OIDCSource != OIDCStatic {
		t.Fatalf("Mode=%q Source=%q", c.Mode, c.OIDCSource)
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

func TestRegistrarAndIssuerAreExclusive(t *testing.T) {
	_, _, err := Load(env(static(map[string]string{"OIDC_REGISTRAR_URL": "http://reg:9092"})), "myapp")
	if err == nil || !strings.Contains(err.Error(), "both set") {
		t.Errorf("err = %v, want a refusal", err)
	}
}

func TestRegistrarModeIgnoresClientCredentials(t *testing.T) {
	c, warns := load(t, base(map[string]string{
		"OIDC_REGISTRAR_URL": "http://reg:9092",
		"OIDC_CLIENT_ID":     "x",
	}))
	if c.OIDCSource != OIDCRegistrar {
		t.Errorf("Source = %q", c.OIDCSource)
	}
	if !hasWarn(warns, "registrar issues the client") {
		t.Errorf("warns = %v", warns)
	}
	if strings.Join(c.Scopes, " ") != "openid profile email groups" {
		t.Errorf("registrar-mode Scopes = %v", c.Scopes)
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
		"PUBLIC_URL":             "HTTPS://App.Example.com/, http://localhost:8080, https://app.example.com",
		"APP_NAME":               "ignored",
		"REDIRECT_HOST_SUFFIXES": "x.example.com",
	}))
	want := []string{"https://app.example.com", "http://localhost:8080"}
	if strings.Join(c.AllowedOrigins, ",") != strings.Join(want, ",") {
		t.Errorf("AllowedOrigins = %v, want %v (normalised, deduplicated, PUBLIC_URL wins)", c.AllowedOrigins, want)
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

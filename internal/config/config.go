// Package config turns the process environment into a validated, immutable
// Config. It replaces the ~570 lines of sed in the 2.x entrypoint.sh: same
// variable names, same defaults, same refuse-to-start checks, but resolved once
// in one place instead of being smeared across shell and nginx templating.
package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/yundera/appshield/internal/forwarded"
	"github.com/yundera/appshield/internal/session"
)

// AuthMode is how the gate decides who gets in. AUTH_HASH was removed in 3.0,
// which takes the 2.x "hash_only" and "both" modes with it.
type AuthMode string

const (
	AuthNone        AuthMode = "none"
	AuthCredentials AuthMode = "credentials_only"
	AuthOIDC        AuthMode = "oidc_only"
)

// OIDCSource is where the OIDC client credentials come from.
type OIDCSource string

const (
	// OIDCRegistrar: the gate registers itself with a registrar on first login
	// and is handed its client id, secret and issuer (zero configuration inside
	// a Yundera mesh stack). See docs/registrar.md.
	OIDCRegistrar OIDCSource = "registrar"
	// OIDCStatic: the operator registered the client at the identity provider
	// and passes its credentials in the environment.
	OIDCStatic OIDCSource = "static"
)

// Paths the gate serves itself. A bypass rule may never shadow one of these:
// in 2.x an ALLOWED_PATHS entry compiled to a regex that outranked the plain
// prefix locations, so ALLOWED_PATHS=login silently sent the login page to the
// backend. 3.0 rejects that at boot instead of misrouting at request time.
// (/login stopped being a gate path in 4.0; the form lives at /AppShield/login.)
var reservedPaths = []string{"health", "nhl-auth", "AppShield"}

// Matches nginx's own hostname validation from the 2.x entrypoint.
var backendHostRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
var cookieNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// Config is fully derived at boot and never mutated afterwards, with the single
// documented exception of the OIDC relying party's allowed-origin set, which the
// registrar may replace on first registration (see internal/oidcrp).
type Config struct {
	// Upstream
	BackendHost string
	BackendPort int
	ListenPort  int

	// Proxy tuning. Buffering defaults off in both directions: 2.x chose
	// compatibility (SSE, long-poll, websockets) over throughput.
	Buffering        bool
	RequestBuffering bool
	ConnectTimeout   time.Duration
	SendTimeout      time.Duration
	ReadTimeout      time.Duration
	MaxBodyBytes     int64 // 0 = unlimited

	// Authentication
	Mode         AuthMode
	Username     string
	Password     string
	PasswordHash string // sha256(PASSWORD + USERNAME), as 2.x computed it
	// PasswordFile is set when no authentication was configured and AUTH_MODE
	// is not "none": EnsurePassword then loads or generates the password there.
	PasswordFile string
	// UsersFile is USERS_FILE: htpasswd bcrypt accounts, loaded by main.
	UsersFile string
	// PasswordFallback: OIDC is on and a password is set too. The password is
	// a break-glass key, accepted only while SSO is unavailable.
	PasswordFallback        bool
	FallbackSessionDuration time.Duration
	SessionDuration         time.Duration
	SessionsFile            string
	// CookieName is the session cookie this gate writes (SESSION_COOKIE_NAME,
	// or derived from AppName). See session.CookieNameFor.
	CookieName string

	// OIDC relying party
	OIDCSource           OIDCSource // set only when Mode == AuthOIDC
	RegistrarURL         string     // OIDCRegistrar
	IssuerURL            string     // OIDCStatic
	ClientID             string     // OIDCStatic
	ClientSecret         string     // OIDCStatic
	InternalIssuerURL    string     // OIDCStatic, optional
	Scopes               []string
	UsernameClaim        string // "" = preferred_username, then email, then sub
	GroupsClaim          string // dotted path into the ID token, default "groups"
	RequiredGroups       []string
	AppName              string
	RedirectHostSuffixes []string
	AppHosts             []string
	AllowedOrigins       []string
	// CanonicalOrigin is PINNED to the first app host and never re-derived from
	// registrar output. When the broker is enabled this becomes the OAuth
	// issuer, baked into every token already signed and every discovery
	// document a remote client has cached. Moving it invalidates all of them.
	CanonicalOrigin string

	// Forwarding headers are believed only from these peers.
	TrustedProxies *forwarded.Trust

	// Identity propagation
	IdentityHeaders bool
	AssertionSecret string
	AssertionTTL    time.Duration

	// OAuth 2.1 broker
	OAuthEnabled       bool
	OAuthResource      string
	OAuthScope         string
	OAuthDataDir       string
	OAuthProtectedPath string

	// Unauthenticated bypasses
	AllowedPaths          []string
	AllowedExtensions     []string
	AllowHashContentPaths bool

	Debug bool
}

// Load reads and validates configuration. getenv and hostname are injected so
// the whole thing is testable without touching the real environment.
//
// It returns warnings (printed at boot, non-fatal) separately from the error
// that refuses the boot outright.
func Load(getenv func(string) string, hostname string) (*Config, []string, error) {
	var warns []string
	c := &Config{}

	// --- upstream, validated before anything else uses these values ---
	c.BackendHost = strings.TrimSpace(getenv("BACKEND_HOST"))
	if !backendHostRe.MatchString(c.BackendHost) {
		return nil, nil, fmt.Errorf("BACKEND_HOST %q is not a valid hostname (allowed: A-Z a-z 0-9 . _ -)", c.BackendHost)
	}
	var err error
	if c.BackendPort, err = port(getenv, "BACKEND_PORT"); err != nil {
		return nil, nil, err
	}
	if c.ListenPort, err = port(getenv, "LISTEN_PORT"); err != nil {
		return nil, nil, err
	}

	// --- proxy tuning ---
	c.Buffering = onOff(getenv("PROXY_BUFFERING"), false)
	c.RequestBuffering = onOff(getenv("PROXY_REQUEST_BUFFERING"), false)
	for _, t := range []struct {
		key string
		dst *time.Duration
	}{
		{"PROXY_CONNECT_TIMEOUT", &c.ConnectTimeout},
		{"PROXY_SEND_TIMEOUT", &c.SendTimeout},
		{"PROXY_READ_TIMEOUT", &c.ReadTimeout},
	} {
		d, err := duration(getenv(t.key), 300*time.Second)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", t.key, err)
		}
		*t.dst = d
	}
	if c.MaxBodyBytes, err = size(getenv("CLIENT_MAX_BODY_SIZE"), 0); err != nil {
		return nil, nil, fmt.Errorf("CLIENT_MAX_BODY_SIZE: %w", err)
	}

	// --- credentials ---
	c.Username = getenv("USER")
	// PASSWORD is taken verbatim, as it always was: trimming it would change
	// the session binding and log everybody out. PASSWORD_FILE is trimmed,
	// since files end in a newline.
	pw := getenv("PASSWORD")
	if strings.TrimSpace(getenv("PASSWORD_FILE")) != "" {
		if pw, err = secret(getenv, "PASSWORD"); err != nil {
			return nil, nil, err
		}
	}
	if pw != "" && c.Username == "" {
		c.Username = "admin"
	}
	c.SetPassword(pw)
	c.UsersFile = strings.TrimSpace(getenv("USERS_FILE"))
	authMode := strings.ToLower(strings.TrimSpace(getenv("AUTH_MODE")))
	if authMode != "" && authMode != "none" {
		return nil, nil, fmt.Errorf("AUTH_MODE %q is not valid: the only value is \"none\" (leave it unset otherwise)", authMode)
	}
	fbHours, err := positiveFloat(getenv("FALLBACK_SESSION_HOURS"), 12)
	if err != nil {
		return nil, nil, fmt.Errorf("FALLBACK_SESSION_HOURS: %w", err)
	}
	c.FallbackSessionDuration = time.Duration(fbHours * float64(time.Hour))

	hours, err := positiveFloat(getenv("SESSION_DURATION_HOURS"), 720)
	if err != nil {
		return nil, nil, fmt.Errorf("SESSION_DURATION_HOURS: %w", err)
	}
	c.SessionDuration = time.Duration(hours * float64(time.Hour))
	c.SessionsFile = def(getenv("SESSIONS_FILE"), "/data/sessions.json")

	// --- OIDC relying party ---
	c.RegistrarURL = strings.TrimRight(strings.TrimSpace(getenv("OIDC_REGISTRAR_URL")), "/")
	c.IssuerURL = strings.TrimRight(strings.TrimSpace(getenv("OIDC_ISSUER_URL")), "/")
	c.ClientID = strings.TrimSpace(getenv("OIDC_CLIENT_ID"))
	if c.ClientSecret, err = secret(getenv, "OIDC_CLIENT_SECRET"); err != nil {
		return nil, nil, err
	}
	c.InternalIssuerURL = strings.TrimRight(strings.TrimSpace(getenv("OIDC_INTERNAL_ISSUER_URL")), "/")
	c.UsernameClaim = strings.TrimSpace(getenv("OIDC_USERNAME_CLAIM"))
	c.GroupsClaim = def(strings.TrimSpace(getenv("OIDC_GROUPS_CLAIM")), "groups")
	c.RequiredGroups = csv(getenv("OIDC_REQUIRED_GROUPS"), false)

	// The public host set. PUBLIC_URL states it outright; without it, the
	// registrar-mode convention derives `<app>-<suffix>` hosts from the
	// container name, and the registrar's answer replaces that guess anyway.
	publicURLs, err := origins(getenv("PUBLIC_URL"))
	if err != nil {
		return nil, nil, err
	}
	c.AppName = strings.ToLower(def(getenv("APP_NAME"), hostname))
	c.CookieName = strings.TrimSpace(getenv("SESSION_COOKIE_NAME"))
	if c.CookieName == "" {
		c.CookieName = session.CookieNameFor(c.AppName)
	} else if !cookieNameRe.MatchString(c.CookieName) {
		return nil, nil, fmt.Errorf("SESSION_COOKIE_NAME %q is not a valid cookie name (allowed: A-Z a-z 0-9 _ -)", c.CookieName)
	}
	c.RedirectHostSuffixes = csv(getenv("REDIRECT_HOST_SUFFIXES"), true)
	if len(publicURLs) > 0 {
		for _, o := range publicURLs {
			u, _ := url.Parse(o)
			c.AppHosts = append(c.AppHosts, u.Host)
		}
		c.AllowedOrigins = publicURLs
	} else if c.AppName != "" {
		for _, s := range c.RedirectHostSuffixes {
			c.AppHosts = append(c.AppHosts, strings.ToLower(c.AppName+"-"+s))
		}
		for _, h := range c.AppHosts {
			c.AllowedOrigins = append(c.AllowedOrigins, "https://"+h)
		}
	}
	if len(c.AllowedOrigins) > 0 {
		c.CanonicalOrigin = c.AllowedOrigins[0]
	}

	// --- trusted proxies ---
	if c.TrustedProxies, err = forwarded.Parse(getenv("TRUSTED_PROXIES")); err != nil {
		return nil, nil, err
	}

	// --- identity propagation ---
	c.IdentityHeaders = onOff(getenv("IDENTITY_HEADERS"), true)
	c.AssertionSecret = strings.TrimSpace(getenv("IDENTITY_ASSERTION_SECRET"))
	ttl, err := positiveFloat(getenv("IDENTITY_ASSERTION_TTL_SECONDS"), 60)
	if err != nil {
		return nil, nil, fmt.Errorf("IDENTITY_ASSERTION_TTL_SECONDS: %w", err)
	}
	if ttl < 5 { // floor, as in 2.x
		ttl = 5
	}
	c.AssertionTTL = time.Duration(ttl * float64(time.Second))

	// --- OAuth broker ---
	c.OAuthResource = strings.TrimSpace(getenv("OAUTH_RESOURCE"))
	c.OAuthEnabled = c.OAuthResource != ""
	c.OAuthScope = def(getenv("OAUTH_SCOPE"), "access")
	c.OAuthDataDir = def(getenv("OAUTH_DATA_DIR"), "/data/oauth")
	c.OAuthProtectedPath = "/"
	if c.OAuthEnabled {
		u, err := url.Parse(c.OAuthResource)
		if err != nil || !u.IsAbs() {
			return nil, nil, fmt.Errorf("OAUTH_RESOURCE %q must be an absolute URL", c.OAuthResource)
		}
		if u.Path != "" {
			c.OAuthProtectedPath = u.Path
		}
		// 2.x derived this path twice — once in shell by stripping scheme://host
		// with sed, once in JS via new URL().pathname — and the two could
		// disagree. One derivation now, so they cannot.
		if c.CanonicalOrigin == "" {
			warns = append(warns, "OAUTH_RESOURCE is set but no PUBLIC_URL (or APP_NAME/REDIRECT_HOST_SUFFIXES) "+
				"could be resolved; falling back to the resource origin as the OAuth issuer")
			c.CanonicalOrigin = u.Scheme + "://" + u.Host
		}
	}

	// --- unauthenticated bypasses ---
	if c.AllowedPaths, err = bypassPaths(getenv("ALLOWED_PATHS")); err != nil {
		return nil, nil, err
	}
	c.AllowedExtensions = extensions(getenv("ALLOWED_EXTENSIONS"))
	c.AllowHashContentPaths = truthy(getenv("ALLOW_HASH_CONTENT_PATHS"))

	c.Debug = truthy(getenv("DEBUG"))

	// --- mode derivation. OIDC wins outright; it does not compose with
	// USER/PASSWORD, as in 2.x. ---
	switch {
	case c.RegistrarURL != "" && c.IssuerURL != "":
		return nil, warns, fmt.Errorf("OIDC_REGISTRAR_URL and OIDC_ISSUER_URL are both set; " +
			"choose one: the registrar hands out client credentials, OIDC_ISSUER_URL means you bring your own")
	case c.RegistrarURL != "":
		c.Mode, c.OIDCSource = AuthOIDC, OIDCRegistrar
		if c.ClientID != "" || c.ClientSecret != "" {
			warns = append(warns, "OIDC_CLIENT_ID/OIDC_CLIENT_SECRET are ignored: the registrar issues the client")
		}
	case c.IssuerURL != "":
		c.Mode, c.OIDCSource = AuthOIDC, OIDCStatic
		if err := c.validateStatic(); err != nil {
			return nil, warns, err
		}
	case c.Password != "" || c.UsersFile != "":
		c.Mode = AuthCredentials
	default:
		c.Mode = AuthNone
	}
	if c.Mode == AuthOIDC && (c.Password != "" || c.UsersFile != "") {
		c.PasswordFallback = true
	}
	if authMode == "none" && (c.Mode != AuthNone || c.OAuthEnabled) {
		return nil, warns, fmt.Errorf("AUTH_MODE=none contradicts the authentication that is configured " +
			"(OIDC, PASSWORD, USERS_FILE or OAUTH_RESOURCE); remove one or the other")
	}
	if c.Mode != AuthOIDC && (c.ClientID != "" || c.ClientSecret != "") {
		warns = append(warns, "OIDC_CLIENT_ID/OIDC_CLIENT_SECRET are set but OIDC_ISSUER_URL is not — OIDC is off")
	}

	// Scopes. The registrar-backed provider (Dex) issues a groups claim on
	// request, so that mode keeps asking for it; a provider of your own may
	// reject a scope it does not know (Google does), so static mode does not.
	scopes := strings.FieldsFunc(getenv("OIDC_SCOPES"), func(r rune) bool { return r == ',' || r == ' ' })
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
		if c.OIDCSource == OIDCRegistrar {
			scopes = append(scopes, "groups")
		}
	}
	if !contains(scopes, "openid") {
		scopes = append([]string{"openid"}, scopes...)
	}
	c.Scopes = scopes

	// The broker grants tokens to the account behind a live SSO session; with
	// no SSO there is no account, and every authorization would dead-end.
	if c.OAuthEnabled && c.Mode != AuthOIDC {
		return nil, warns, fmt.Errorf("OAUTH_RESOURCE requires OIDC (OIDC_ISSUER_URL or OIDC_REGISTRAR_URL): " +
			"the broker issues tokens on behalf of an SSO-authenticated account")
	}

	// --- removed settings. Each warns; each refuses the boot if it was the
	// only thing standing between the backend and the internet. ---
	removed := []struct {
		key, note string
	}{
		{"AUTH_HASH", "removed in 3.0; machine access is now the OAuth 2.1 broker (OAUTH_RESOURCE)"},
		{"AUTH_HASH_MODE", "removed in 3.0 along with AUTH_HASH"},
		{"AUTH_HASH_FILE", "removed in 3.0 along with AUTH_HASH"},
		{"CREDENTIAL_VALIDATE_URL", "removed in 2.0.8; the CasaOS bridge it delegated to is retired"},
		{"CREDENTIAL_CACHE_TTL_SECONDS", "removed in 2.0.8"},
		{"MCP_OAUTH_RESOURCE", "removed in 4.0; use OAUTH_RESOURCE (same value)"},
		{"OAUTH_LEGACY_SWEEP", "removed in 4.0; delete the 2.x oauth/{AccessToken,Session,Grant,Interaction,DeviceCode} directories by hand"},
	}
	sawRemovedAuth := false
	for _, r := range removed {
		if strings.TrimSpace(getenv(r.key)) == "" {
			continue
		}
		warns = append(warns, fmt.Sprintf("%s is set but ignored — %s", r.key, r.note))
		if r.key == "AUTH_HASH" || r.key == "CREDENTIAL_VALIDATE_URL" {
			sawRemovedAuth = true
		}
	}
	if sawRemovedAuth && c.Mode == AuthNone && !c.OAuthEnabled {
		return nil, warns, fmt.Errorf(
			"refusing to start unprotected: the only authentication configured (AUTH_HASH and/or " +
				"CREDENTIAL_VALIDATE_URL) has been removed. Configure OIDC_REGISTRAR_URL, USER+PASSWORD, " +
				"or OAUTH_RESOURCE")
	}

	if c.AssertionSecret != "" && !c.IdentityHeaders {
		warns = append(warns, "IDENTITY_ASSERTION_SECRET is set but IDENTITY_HEADERS is off — no assertion will be emitted")
	}
	if len(c.RequiredGroups) > 0 && c.Mode != AuthOIDC {
		warns = append(warns, "OIDC_REQUIRED_GROUPS is set but OIDC is not enabled — it will not be enforced")
	}
	if len(c.RequiredGroups) > 0 && c.Mode == AuthOIDC && c.GroupsClaim == "groups" && !contains(c.Scopes, "groups") {
		warns = append(warns, "OIDC_REQUIRED_GROUPS is set but OIDC_SCOPES does not request \"groups\"; "+
			"unless your provider sends the groups claim anyway, every login will be refused")
	}
	// Fail closed. A gate with nothing configured used to proxy everything,
	// which is how a store app installed where its platform provides no SSO
	// (the OIDC_REGISTRAR_URL it interpolates comes out empty) would have
	// ended up on the internet unprotected. It now gets a generated password
	// instead; running open takes an explicit AUTH_MODE=none.
	if c.Mode == AuthNone {
		if authMode == "none" {
			warns = append(warns, "AUTH_MODE=none: no authentication — every request is proxied straight through")
		} else {
			c.Mode = AuthCredentials
			if c.Username == "" {
				c.Username = "admin"
			}
			c.PasswordFile = filepath.Join(filepath.Dir(c.SessionsFile), "password")
		}
	}

	return c, warns, nil
}

// SetPassword sets the password and the session binding derived from it.
func (c *Config) SetPassword(pw string) {
	c.Password = pw
	sum := sha256.Sum256([]byte(c.Password + c.Username))
	c.PasswordHash = hex.EncodeToString(sum[:])
}

// EnsurePassword loads the generated password from PasswordFile, creating it
// on first boot. It does nothing unless Load decided a password must be
// generated. It returns true when the password was created just now.
func (c *Config) EnsurePassword() (bool, error) {
	if c.PasswordFile == "" {
		return false, nil
	}
	if raw, err := readFile(c.PasswordFile); err == nil {
		if pw := strings.TrimSpace(string(raw)); pw != "" {
			c.SetPassword(pw)
			return false, nil
		}
	}
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return false, err
	}
	pw := base64.RawURLEncoding.EncodeToString(b)
	if err := writeFile(c.PasswordFile, []byte(pw+"\n")); err != nil {
		return false, fmt.Errorf("storing the generated password in %s: %w (mount a writable /data, "+
			"or set PASSWORD)", c.PasswordFile, err)
	}
	c.SetPassword(pw)
	return true, nil
}

// validateStatic checks a bring-your-own-client configuration is complete.
// Each missing piece would otherwise surface as a confusing failure on the
// first login rather than at boot.
func (c *Config) validateStatic() error {
	if err := absHTTP("OIDC_ISSUER_URL", c.IssuerURL); err != nil {
		return err
	}
	if c.InternalIssuerURL != "" {
		if err := absHTTP("OIDC_INTERNAL_ISSUER_URL", c.InternalIssuerURL); err != nil {
			return err
		}
	}
	if c.ClientID == "" {
		return fmt.Errorf("OIDC_ISSUER_URL is set but OIDC_CLIENT_ID is not")
	}
	if c.ClientSecret == "" {
		return fmt.Errorf("OIDC_ISSUER_URL is set but neither OIDC_CLIENT_SECRET nor OIDC_CLIENT_SECRET_FILE is")
	}
	if len(c.AllowedOrigins) == 0 {
		return fmt.Errorf("OIDC_ISSUER_URL is set but PUBLIC_URL is not: the gate needs its public address " +
			"to build the redirect URI you registered at the provider (PUBLIC_URL + /AppShield/sso/callback)")
	}
	return nil
}

// --- parsing helpers ---

// readFile and writeFile are swapped out by tests.
var (
	readFile  = os.ReadFile
	writeFile = func(name string, data []byte) error { return os.WriteFile(name, data, 0o600) }
)

// secret reads KEY, or the file named by KEY_FILE (the Docker secrets
// convention). Setting both is ambiguous and refused.
func secret(getenv func(string) string, key string) (string, error) {
	v := strings.TrimSpace(getenv(key))
	path := strings.TrimSpace(getenv(key + "_FILE"))
	switch {
	case v != "" && path != "":
		return "", fmt.Errorf("%s and %s_FILE are both set; choose one", key, key)
	case path != "":
		raw, err := readFile(path)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", key, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return v, nil
}

// origins parses PUBLIC_URL: comma-separated absolute http(s) origins. A path
// is tolerated only if it is "/", since the gate always sits at the root of
// its host.
func origins(v string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range csv(v, false) {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return nil, fmt.Errorf("PUBLIC_URL entry %q must be an absolute http(s) URL such as https://app.example.com", raw)
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("PUBLIC_URL entry %q must be an origin, without a path: AppShield serves the whole host", raw)
		}
		o := strings.ToLower(u.Scheme + "://" + u.Host)
		if !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	return out, nil
}

func absHTTP(key, v string) error {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s %q must be an absolute http(s) URL", key, v)
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func def(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func port(getenv func(string) string, key string) (int, error) {
	raw := strings.TrimSpace(getenv(key))
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%s %q must be an integer between 1 and 65535", key, raw)
	}
	return n, nil
}

// onOff follows the 2.x convention: off/false/0/no disable, anything else
// (including empty) takes the default.
func onOff(v string, dflt bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return dflt
	case "off", "false", "0", "no":
		return false
	default:
		return true
	}
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// duration parses nginx-style times: a bare number is seconds, or a suffix of
// ms/s/m/h/d.
func duration(v string, dflt time.Duration) (time.Duration, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return dflt, nil
	}
	units := []struct {
		suffix string
		mul    time.Duration
	}{
		{"ms", time.Millisecond},
		{"s", time.Second},
		{"m", time.Minute},
		{"h", time.Hour},
		{"d", 24 * time.Hour},
	}
	for _, u := range units {
		if !strings.HasSuffix(v, u.suffix) {
			continue
		}
		n, err := strconv.ParseFloat(strings.TrimSuffix(v, u.suffix), 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("%q is not a valid duration", v)
		}
		return time.Duration(n * float64(u.mul)), nil
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%q is not a valid duration", v)
	}
	return time.Duration(n * float64(time.Second)), nil
}

// size parses nginx-style byte sizes: bare bytes, or k/m/g suffixes. 0 means
// unlimited, matching client_max_body_size.
func size(v string, dflt int64) (int64, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return dflt, nil
	}
	mul := int64(1)
	switch {
	case strings.HasSuffix(v, "k"):
		mul, v = 1<<10, strings.TrimSuffix(v, "k")
	case strings.HasSuffix(v, "m"):
		mul, v = 1<<20, strings.TrimSuffix(v, "m")
	case strings.HasSuffix(v, "g"):
		mul, v = 1<<30, strings.TrimSuffix(v, "g")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%q is not a valid size", v)
	}
	return n * mul, nil
}

func positiveFloat(v string, dflt float64) (float64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return dflt, nil
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q must be a positive number", v)
	}
	return n, nil
}

func csv(v string, lower bool) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lower {
			part = strings.ToLower(part)
		}
		out = append(out, part)
	}
	return out
}

// bypassPaths normalises ALLOWED_PATHS the way 2.x did (strip surrounding
// slashes and spaces) but treats the result as a literal path prefix rather
// than splicing it into a regex, closing the config-injection hole at
// in the 2.x entrypoint, where an unescaped `.*` became an unbounded bypass.
func bypassPaths(v string) ([]string, error) {
	var out []string
	for _, p := range csv(v, false) {
		p = strings.Trim(p, "/")
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		first := p
		if i := strings.IndexByte(p, '/'); i >= 0 {
			first = p[:i]
		}
		for _, r := range reservedPaths {
			if strings.EqualFold(first, r) {
				return nil, fmt.Errorf("ALLOWED_PATHS entry %q would shadow the gate's own /%s route; "+
					"choose a different path", p, r)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func extensions(v string) []string {
	var out []string
	for _, e := range csv(v, true) {
		out = append(out, strings.TrimPrefix(e, "."))
	}
	return out
}

// FromEnv is the production entry point.
func FromEnv() (*Config, []string, error) {
	host, _ := os.Hostname()
	return Load(os.Getenv, host)
}

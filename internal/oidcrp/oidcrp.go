// Package oidcrp is the OIDC relying party: the gate's SSO login.
//
// The operator registered a client at their identity provider and passed
// OIDC_ISSUER_URL / OIDC_CLIENT_ID / OIDC_CLIENT_SECRET; it works with any
// OpenID Connect provider. (Until 5.0 the gate could also register itself with
// a registrar, OIDC_REGISTRAR_URL; that mode is gone.) Discovery is lazy, on
// the first login, so a gate boots while its provider is still starting.
package oidcrp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/yundera/appshield/internal/authn"
	"github.com/yundera/appshield/internal/config"
	"github.com/yundera/appshield/internal/proxy"
	"github.com/yundera/appshield/internal/routes"
	"github.com/yundera/appshield/internal/session"
	"github.com/yundera/appshield/web"
)

const (
	CallbackPath    = routes.SSOCallback
	PostLogoutPath  = routes.LoggedOut
	BackchannelPath = routes.SSOBackchannel

	// flowTTL bounds how long a half-finished login may sit in memory.
	flowTTL = 10 * time.Minute

	backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

	// failureBackoff is how long a failed discovery is answered from memory.
	// Every page load during an outage would otherwise send a discovery
	// request of its own.
	failureBackoff = 5 * time.Second

	// probeTTL is how long a successful liveness probe of the OP vouches for it,
	// so a burst of logins costs one probe, not one each.
	probeTTL = 5 * time.Second
	// probeTimeout bounds the probe. The OP is on the box; one that takes longer
	// than this to serve a static document is not going to complete a login.
	probeTimeout = 2 * time.Second

	// retryAfterSeconds is both the Retry-After header and the page's own
	// refresh interval.
	retryAfterSeconds = 15
)

// unavailablePage is shown instead of a bare 502 whenever sign-in cannot
// proceed because the OP is not answering. On a deployment that runs no OP
// until it has a login method — a freshly installed box nobody has claimed
// yet — that is the expected state, not a fault.
var unavailablePage = template.Must(template.New("unavailable").Parse(web.UnavailableHTML))

// flow is one in-flight authorization request, keyed by state.
type flow struct {
	verifier    string
	originalURI string
	created     time.Time
}

// registration is the configured client plus everything discovery derived
// from it.
type registration struct {
	clientID     string
	clientSecret string
	issuer       string

	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	// jwksURI is kept for logout, which has to ask the OP for its keys afresh
	// rather than trust the verifier's cache. See hintUsable.
	jwksURI    string
	endSession string

	// http carries every request the gate itself sends to the issuer:
	// discovery, the code exchange and the JWKS fetches. See backchannel.
	http *http.Client
}

// backchannel keeps the gate's own calls to the issuer on the box.
//
// The issuer is a public hostname and has to stay one: the string is the
// discovery URL, the `iss` of every token and where the browser is sent. But
// resolved from inside a deployment it leads out through the gateway/CDN and
// back in — for a call between two containers on one bridge. When
// OIDC_INTERNAL_ISSUER_URL names an internal address for the same issuer, requests for a URL under the
// public issuer go to the same path under the internal one instead.
//
// Only the dial moves. Every URL string is untouched, so go-oidc's issuer check
// passes unmodified, and the authorization and end-session endpoints — which
// the gate never fetches, only redirects to — stay public.
type backchannel struct {
	public, internal *url.URL
	next             http.RoundTripper
}

func (b *backchannel) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != b.public.Scheme || r.URL.Host != b.public.Host {
		return b.next.RoundTrip(r)
	}
	// Under the issuer's path, on a segment boundary: /dex and /dex/token, not
	// /dexter.
	rest, ok := strings.CutPrefix(r.URL.Path, b.public.Path)
	if !ok || (rest != "" && rest[0] != '/') {
		return b.next.RoundTrip(r)
	}
	r = r.Clone(r.Context()) // a RoundTripper must not modify its request
	r.URL.Scheme, r.URL.Host = b.internal.Scheme, b.internal.Host
	r.URL.Path, r.URL.RawPath = b.internal.Path+rest, ""
	r.Host = ""
	return b.next.RoundTrip(r)
}

// backchannelClient builds the client for the gate's calls to the issuer. With
// no internal address it is the plain client, and those calls go wherever the
// public issuer resolves.
func (c *Client) backchannelClient(issuer, internal string) (*http.Client, error) {
	if internal == "" {
		return c.http, nil
	}
	pub, err := parseBase(issuer)
	if err != nil {
		return nil, fmt.Errorf("issuer_url: %w", err)
	}
	in, err := parseBase(internal)
	if err != nil {
		return nil, fmt.Errorf("internal_issuer_url: %w", err)
	}
	next := c.http.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	return &http.Client{
		Timeout:   c.http.Timeout,
		Transport: &backchannel{public: pub, internal: in, next: next},
	}, nil
}

func parseBase(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%q is not an http(s) URL", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

type Client struct {
	cfg      *config.Config
	sessions *session.Store
	http     *http.Client
	now      func() time.Time

	// regMu serialises discovery, which also collapses concurrent
	// first-logins into a single discovery request.
	regMu sync.Mutex
	reg   *registration
	// lastFailure is when ensure last failed; within failureBackoff of it the
	// failure is returned again without contacting the OP.
	lastFailure time.Time
	lastErr     error

	// probeMu guards the last successful liveness probe of the OP.
	probeMu  sync.Mutex
	probed   *registration
	probedAt time.Time

	// allowedOrigins is PUBLIC_URL, fallbackOrigin its first entry. Both are
	// fixed at boot.
	allowedOrigins map[string]bool
	fallbackOrigin string

	flowsMu sync.Mutex
	flows   map[string]*flow
}

func New(cfg *config.Config, sessions *session.Store, now func() time.Time) *Client {
	if now == nil {
		now = time.Now
	}
	origins := map[string]bool{}
	for _, o := range cfg.AllowedOrigins {
		origins[o] = true
	}
	return &Client{
		cfg:            cfg,
		sessions:       sessions,
		now:            now,
		http:           &http.Client{Timeout: 15 * time.Second},
		allowedOrigins: origins,
		fallbackOrigin: cfg.CanonicalOrigin,
		flows:          map[string]*flow{},
	}
}

func (c *Client) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+routes.SSOLogin, c.handleLogin)
	mux.HandleFunc("GET "+CallbackPath, c.handleCallback)
	mux.HandleFunc("POST "+BackchannelPath, c.handleBackchannelLogout)
}

// --- registration --------------------------------------------------------

// ensure returns the registration, discovering the OP on first use. A failure
// is remembered only for failureBackoff: after that the next request retries
// rather than inheriting a dead result forever.
func (c *Client) ensure(ctx context.Context) (*registration, error) {
	c.regMu.Lock()
	defer c.regMu.Unlock()
	if c.reg != nil {
		return c.reg, nil
	}
	if !c.lastFailure.IsZero() && c.now().Sub(c.lastFailure) < failureBackoff {
		return nil, fmt.Errorf("backing off after a failed discovery: %w", c.lastErr)
	}
	reg, err := c.discover(ctx, c.cfg.ClientID, c.cfg.ClientSecret, c.cfg.IssuerURL, c.cfg.InternalIssuerURL)
	if err != nil {
		c.lastFailure, c.lastErr = c.now(), err
		return nil, err
	}
	log.Printf("[oidc] using client %s at %s", reg.clientID, reg.issuer)
	c.lastFailure, c.lastErr = time.Time{}, nil
	c.reg = reg
	return reg, nil
}

// discover turns client credentials into a usable registration: it fetches the
// issuer's discovery document over the back-channel and builds the verifier.
func (c *Client) discover(ctx context.Context, clientID, clientSecret, issuer, internalIssuer string) (*registration, error) {
	// No fallback to the public path when the internal one fails: a silent
	// detour is exactly what hid the round trip this exists to remove. The
	// failure is not cached, so the next login retries.
	backHTTP, err := c.backchannelClient(issuer, internalIssuer)
	if err != nil {
		return nil, err
	}
	// The provider keeps this client for its key set, so later JWKS refreshes
	// follow it too.
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, backHTTP), issuer)
	if err != nil {
		return nil, fmt.Errorf("discovering %s: %w", issuer, err)
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
		JWKSURI    string `json:"jwks_uri"`
	}
	_ = provider.Claims(&meta)

	return &registration{
		clientID:     clientID,
		clientSecret: clientSecret,
		issuer:       issuer,
		provider:     provider,
		verifier:     provider.Verifier(&oidc.Config{ClientID: clientID}),
		jwksURI:      meta.JWKSURI,
		endSession:   meta.EndSession,
		http:         backHTTP,
	}, nil
}

// opAlive reports whether the OP answers its discovery document over the
// back-channel. A registration outlives the OP it was made with: a gate that
// registered while the OP was up would otherwise keep sending browsers to an
// authorization endpoint nothing serves — a proxy 502 the gate never sees.
func (c *Client) opAlive(ctx context.Context, reg *registration) bool {
	c.probeMu.Lock()
	fresh := c.probed == reg && c.now().Sub(c.probedAt) < probeTTL
	c.probeMu.Unlock()
	if fresh {
		return true
	}

	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(reg.issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return false
	}
	resp, err := reg.http.Do(req)
	if err != nil {
		log.Printf("[oidc] the OP is not answering: %v", err)
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("[oidc] the OP is not answering: discovery returned %d", resp.StatusCode)
		return false
	}

	c.probeMu.Lock()
	c.probed, c.probedAt = reg, c.now()
	c.probeMu.Unlock()
	return true
}

// Available implements authn.SSOStatus: whether a login started now could
// reach the OP. It registers if needed and probes the OP, both of which are
// cached for a few seconds, so calling it per login attempt is cheap.
func (c *Client) Available(r *http.Request) bool {
	reg, err := c.ensure(r.Context())
	if err != nil {
		return false
	}
	if !c.opAlive(r.Context(), reg) {
		c.forget(reg)
		return false
	}
	return true
}

// forget drops a registration whose OP stopped answering, so the next login
// discovers afresh — the OP may come back with new keys or endpoints.
func (c *Client) forget(reg *registration) {
	c.regMu.Lock()
	defer c.regMu.Unlock()
	if c.reg == reg {
		c.reg = nil
		c.lastFailure, c.lastErr = c.now(), errors.New("the OP stopped answering")
	}
}

// unavailable renders the sign-in-unavailable page. retry is where its refresh
// goes; empty means this request again, which for the SSO login route is the
// login itself. Never says why: upstream errors stay in the log.
func (c *Client) unavailable(w http.ResponseWriter, r *http.Request, retry string) {
	if retry == "" {
		retry = r.URL.RequestURI()
	}
	// With a fallback password the page offers it, back to where the login
	// was headed: the original target for a login, the retry for a callback.
	password := ""
	if c.cfg.PasswordFallback {
		target := retry
		if target == r.URL.RequestURI() {
			target = authn.SafeRedirect(r, r.URL.Query().Get("redirect"))
		}
		password = routes.Login + "?redirect=" + url.QueryEscape(target)
	}

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Retry-After", fmt.Sprint(retryAfterSeconds))
	w.WriteHeader(http.StatusServiceUnavailable)
	if err := unavailablePage.Execute(w, struct{ RetryURL, PasswordURL string }{retry, password}); err != nil {
		log.Printf("[oidc] rendering the unavailable page: %v", err)
	}
}

// chosenOrigin picks the origin to build a redirect_uri from: this request's
// own if we recognise it, otherwise the fallback.
func (c *Client) chosenOrigin(r *http.Request) string {
	origin := authn.PublicOrigin(r)
	if c.allowedOrigins[origin] {
		return origin
	}
	if c.fallbackOrigin != "" {
		return c.fallbackOrigin
	}
	return origin
}

func (c *Client) oauth2Config(reg *registration, r *http.Request) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     reg.clientID,
		ClientSecret: reg.clientSecret,
		Endpoint:     reg.provider.Endpoint(),
		RedirectURL:  c.chosenOrigin(r) + CallbackPath,
		Scopes:       c.cfg.Scopes,
	}
}

// --- login ---------------------------------------------------------------

func (c *Client) handleLogin(w http.ResponseWriter, r *http.Request) {
	reg, err := c.ensure(r.Context())
	if err != nil {
		log.Printf("[oidc] discovery failed: %v", err)
		c.unavailable(w, r, "")
		return
	}
	if !c.opAlive(r.Context(), reg) {
		c.forget(reg)
		c.unavailable(w, r, "")
		return
	}

	verifier := oauth2.GenerateVerifier()
	state, err := randomState()
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	c.flowsMu.Lock()
	c.sweepFlowsLocked()
	c.flows[state] = &flow{
		verifier:    verifier,
		originalURI: authn.SafeRedirect(r, r.URL.Query().Get("redirect")),
		created:     c.now(),
	}
	c.flowsMu.Unlock()

	authURL := c.oauth2Config(reg, r).AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (c *Client) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	reg, err := c.ensure(r.Context())
	if err != nil {
		log.Printf("[oidc] discovery failed: %v", err)
		// The flow is left in place: refreshing back to the app restarts the
		// login, while refreshing this callback would only find it used.
		c.unavailable(w, r, c.flowTarget(q.Get("state")))
		return
	}

	if errCode := q.Get("error"); errCode != "" {
		log.Printf("[oidc] provider returned error %q", errCode)
		http.Error(w, "Sign-in was not completed", http.StatusBadRequest)
		return
	}

	state := q.Get("state")
	c.flowsMu.Lock()
	f, ok := c.flows[state]
	delete(c.flows, state) // single use
	c.flowsMu.Unlock()
	if !ok || c.now().Sub(f.created) > flowTTL {
		// A restart mid-login orphans in-flight flows; this is the honest
		// answer rather than a confusing 500.
		http.Error(w, "This sign-in link has expired. Please try again.", http.StatusBadRequest)
		return
	}

	tok, err := c.oauth2Config(reg, r).Exchange(oidc.ClientContext(r.Context(), reg.http), q.Get("code"), oauth2.VerifierOption(f.verifier))
	if err != nil {
		log.Printf("[oidc] code exchange failed: %v", err)
		c.unavailable(w, r, flowRetry(f))
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		log.Print("[oidc] token response contained no id_token")
		c.unavailable(w, r, flowRetry(f))
		return
	}
	idToken, err := reg.verifier.Verify(r.Context(), rawID)
	if err != nil {
		log.Printf("[oidc] id_token verification failed: %v", err)
		c.unavailable(w, r, flowRetry(f))
		return
	}

	claims := claimsFrom(idToken, c.cfg.UsernameClaim, c.cfg.GroupsClaim)

	// Refuse before minting: leaving an unusable cookie behind would make
	// every later request a 403 the user cannot clear.
	if !c.groupsAllowed(claims.Groups) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(web.ForbiddenHTML)
		return
	}

	var sidClaim struct {
		Sid string `json:"sid"`
	}
	_ = idToken.Claims(&sidClaim)

	sess := &session.Session{
		Expires: c.sessions.NewExpiry(c.cfg.SessionDuration),
		OIDCSub: idToken.Subject,
		Claims:  claims,
		IDToken: rawID,
		OIDCSid: sidClaim.Sid,
		// Recorded so a session outlives neither a change of client nor of
		// provider (see session.Methods).
		OIDCIssuer:   c.cfg.IssuerURL,
		OIDCClientID: c.cfg.ClientID,
	}
	id, err := c.sessions.Create(sess)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     c.cfg.CookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   proxy.Scheme(r) == "https",
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(c.cfg.SessionDuration / time.Second),
	})
	log.Printf("[oidc] login ok for sub=%s", idToken.Subject)

	target := f.originalURI
	if target == "" {
		target = "/"
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// claimsFrom maps the ID token onto the session's claim record.
//
// `user` is usernameClaim when configured and present, then
// preferred_username -> email -> sub, so there is always something to show.
// Groups come from groupsClaim, a dotted path into the token (Keycloak puts
// realm roles at realm_access.roles), and may be an array or a single string.
func claimsFrom(idToken *oidc.IDToken, usernameClaim, groupsClaim string) *session.Claims {
	var all map[string]any
	_ = idToken.Claims(&all)

	user := ""
	if usernameClaim != "" {
		user = stringClaim(all, usernameClaim)
	}
	for _, k := range []string{"preferred_username", "email"} {
		if user == "" {
			user = stringClaim(all, k)
		}
	}
	if user == "" {
		user = idToken.Subject
	}
	if groupsClaim == "" {
		groupsClaim = "groups"
	}
	return &session.Claims{
		Sub:    idToken.Subject,
		User:   user,
		Email:  stringClaim(all, "email"),
		Name:   stringClaim(all, "name"),
		Groups: listClaim(all, groupsClaim),
	}
}

// lookup walks a dotted claim path. A key that itself contains a dot (some
// providers namespace claims as URLs) is tried whole first.
func lookup(claims map[string]any, path string) any {
	if v, ok := claims[path]; ok {
		return v
	}
	head, rest, found := strings.Cut(path, ".")
	if !found {
		return nil
	}
	next, ok := claims[head].(map[string]any)
	if !ok {
		return nil
	}
	return lookup(next, rest)
}

func stringClaim(claims map[string]any, path string) string {
	s, _ := lookup(claims, path).(string)
	return s
}

func listClaim(claims map[string]any, path string) []string {
	switch v := lookup(claims, path).(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (c *Client) groupsAllowed(groups []string) bool {
	if len(c.cfg.RequiredGroups) == 0 {
		return true
	}
	for _, want := range c.cfg.RequiredGroups {
		for _, have := range groups {
			if have == want {
				return true
			}
		}
	}
	return false
}

// flowTarget is where an in-flight login was headed, without consuming it.
func (c *Client) flowTarget(state string) string {
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	return flowRetry(c.flows[state])
}

// flowRetry is where the unavailable page sends a callback that failed: back to
// the page the login started from, which challenges again. "/" when unknown.
func flowRetry(f *flow) string {
	if f == nil || f.originalURI == "" {
		return "/"
	}
	return f.originalURI
}

// sweepFlowsLocked drops abandoned logins. Callers hold flowsMu.
func (c *Client) sweepFlowsLocked() {
	cutoff := c.now().Add(-flowTTL)
	for state, f := range c.flows {
		if f.created.Before(cutoff) {
			delete(c.flows, state)
		}
	}
}

// PendingFlows is exported for tests and diagnostics.
func (c *Client) PendingFlows() int {
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	return len(c.flows)
}

// --- logout --------------------------------------------------------------

// EndSessionURL implements authn.Logouter. It never triggers discovery:
// logging out must not be the thing that first contacts the OP.
func (c *Client) EndSessionURL(r *http.Request, sess *session.Session) string {
	c.regMu.Lock()
	reg := c.reg
	c.regMu.Unlock()

	if reg == nil || reg.endSession == "" || sess == nil || sess.IDToken == "" {
		return ""
	}
	// An OP that is not answering cannot end its session either, and sending
	// the browser there lands it on a proxy error after the gate session is
	// already gone. The local "Signed out" page is the honest answer.
	if !c.opAlive(r.Context(), reg) {
		return ""
	}
	u, err := url.Parse(reg.endSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", reg.clientID)
	if c.hintUsable(r.Context(), reg, sess.IDToken) {
		q.Set("id_token_hint", sess.IDToken)
		q.Set("post_logout_redirect_uri", c.chosenOrigin(r)+PostLogoutPath)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// hintUsable reports whether the OP can still verify this session's ID token.
//
// The token is the one from login, kept for the whole session — 30 days by
// default — while an OP rotates its signing keys far more often (Dex: every 6h,
// each key kept for verification about a day more). An OP accepts an EXPIRED
// hint, by spec, but not one whose signing key it has dropped: Dex answers 400
// "Invalid id_token_hint" and the user is left on an error page, signed out of
// this app and of nothing else.
//
// So check the signature against the OP's current key set first — fetched now,
// not the login verifier's cached copy: that cache is only replaced when a
// token arrives signed by a key it has never seen, so it goes on vouching for a
// key long after the OP dropped it. When it no
// longer verifies, the hint is left out — and post_logout_redirect_uri with it,
// which an OP only honours for a client the hint names (Dex: 400 "requires
// id_token_hint"). The OP then asks the user to confirm and ends its session on
// its own page: one extra click, and no return to this app, in exchange for a
// logout that works.
//
// A key set that cannot be fetched counts as unusable too. Sending a hint the
// OP may reject is the failure being avoided; asking for a confirmation is not.
func (c *Client) hintUsable(ctx context.Context, reg *registration, rawIDToken string) bool {
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, reg.http), 5*time.Second)
	defer cancel()
	current := oidc.NewVerifier(reg.issuer, oidc.NewRemoteKeySet(ctx, reg.jwksURI),
		&oidc.Config{ClientID: reg.clientID, SkipExpiryCheck: true})
	if _, err := current.Verify(ctx, rawIDToken); err != nil {
		log.Printf("[oidc] logout without id_token_hint: the session's ID token no longer verifies against the OP's keys (%v)", err)
		return false
	}
	return true
}

// --- back-channel logout -------------------------------------------------

// handleBackchannelLogout receives a signed logout token when another app ends
// the shared session. Unauthenticated by design: the signature is the
// authentication.
func (c *Client) handleBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	// Discover now if this gate has not yet. Discovery is lazy (the first login
	// triggers it), but sessions persist across restarts: a gate restarted since
	// its last login can hold live sessions and still have no keys, and an OP
	// does not retry a rejected logout token, so answering 503 here would leave
	// those sessions alive through a sign-out. This is a server-to-server call
	// from the OP itself, so it is safe to contact the OP while handling it.
	reg, err := c.ensure(r.Context())
	if err != nil {
		// The OP is unreachable for discovery: retryable, so say so rather than
		// failing permanently.
		log.Printf("[oidc] back-channel logout: cannot verify without discovery: %v", err)
		http.Error(w, "temporarily_unavailable", http.StatusServiceUnavailable)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	raw := r.PostFormValue("logout_token")
	if raw == "" {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}

	n, err := c.applyLogoutToken(r.Context(), reg, raw)
	if err != nil {
		log.Printf("[oidc] rejected back-channel logout: %v", err)
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}

	log.Printf("[oidc] back-channel logout ended %d session(s)", n)
	// Always 200 with an empty body, even for zero matches: reporting
	// otherwise would leak whether this user has a session on this app.
	w.WriteHeader(http.StatusOK)
}

type logoutToken struct {
	Events map[string]json.RawMessage `json:"events"`
	Nonce  string                     `json:"nonce"`
	Sid    string                     `json:"sid"`
	Sub    string                     `json:"sub"`
}

func (c *Client) applyLogoutToken(ctx context.Context, reg *registration, raw string) (int, error) {
	// Verify signature, issuer and audience against the OP's JWKS.
	tok, err := reg.verifier.Verify(ctx, raw)
	if err != nil {
		return 0, fmt.Errorf("signature/claims: %w", err)
	}
	var lt logoutToken
	if err := tok.Claims(&lt); err != nil {
		return 0, fmt.Errorf("claims: %w", err)
	}
	if _, ok := lt.Events[backchannelEvent]; !ok {
		return 0, errors.New("missing the back-channel logout event claim")
	}
	// An ID token replayed as a logout token would carry a nonce. Its absence
	// is what distinguishes the two.
	if lt.Nonce != "" {
		return 0, errors.New("logout token must not carry a nonce")
	}
	if lt.Sid == "" && lt.Sub == "" {
		return 0, errors.New("logout token carries neither sid nor sub")
	}

	var legacy int
	n := c.sessions.Revoke(func(_ string, sess *session.Session) bool {
		switch {
		case lt.Sid != "" && sess.OIDCSid != "":
			return sess.OIDCSid == lt.Sid
		case lt.Sub != "" && sess.OIDCSub != "":
			// Sessions minted before the gate recorded sid can never match a
			// sid-bearing token, so they would otherwise survive every logout
			// for their full TTL while looking exactly like broken logout.
			// The fallback is scoped to those and ages out with them.
			if sess.OIDCSub == lt.Sub {
				if sess.OIDCSid == "" {
					legacy++
				}
				return true
			}
		}
		return false
	})
	if legacy > 0 {
		log.Printf("[oidc] back-channel logout matched %d pre-sid legacy session(s)", legacy)
	}
	return n, nil
}

// randomState produces the CSRF state parameter binding the authorization
// request to its callback.
func randomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

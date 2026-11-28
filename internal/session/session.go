// Package session stores who is logged in.
//
// The on-disk format is deliberately unchanged from 2.x so an upgrade does not
// log everybody out: same JSON shape, same field names, same millisecond
// timestamps. Sessions whose only credential was AUTH_HASH are dropped on load,
// since 3.0 removed that mechanism.
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CookieName is the session cookie's name before 4.2, and the prefix of every
// name since. Cookies are host-only by design (no Domain attribute), so each
// app's gate holds its own session — which is precisely why OIDC back-channel
// logout is needed to end them all at once.
const CookieName = "appshield_session"

// CookieNameFor is the cookie a gate writes. Browsers scope cookies by host and
// ignore the port, so gates sharing a host (`http://192.168.1.10:20000` and
// `:20001`) used to overwrite each other's `appshield_session`. Each gate now
// writes its own name, derived from its app name.
func CookieNameFor(appName string) string {
	if appName == "" {
		return CookieName
	}
	sum := sha256.Sum256([]byte(appName))
	return CookieName + "_" + hex.EncodeToString(sum[:4])
}

// FromRequest finds this store's session among the request's cookies. Any
// cookie named `appshield_session` or `appshield_session_*`, or named exactly
// `name`, is a candidate; the first whose value is a live session in this store
// wins. Reading every candidate rather than only `name` is what keeps a 4.1
// session (old name) and a renamed gate (new derived name) signed in, and a
// sibling gate's cookie on the same host is simply not found here.
//
// It returns the session id and the name of the cookie that carried it.
func (s *Store) FromRequest(r *http.Request, name string) (id, cookie string, sess *Session, ok bool) {
	for _, c := range r.Cookies() {
		if c.Name != name && c.Name != CookieName && !strings.HasPrefix(c.Name, CookieName+"_") {
			continue
		}
		if sess, ok := s.Get(c.Value); ok {
			return c.Value, c.Name, sess, true
		}
	}
	return "", "", nil, false
}

// saveDebounce coalesces bursts of mutations into one write, matching the
// 100 ms trailing-edge debounce of the 2.x auth service.
const saveDebounce = 100 * time.Millisecond

// Claims is the identity an OIDC login produced. Additive: sessions restored
// from an older file simply have none and degrade to just the subject.
type Claims struct {
	Sub    string   `json:"sub,omitempty"`
	User   string   `json:"user,omitempty"`
	Email  string   `json:"email,omitempty"`
	Name   string   `json:"name,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// Session is one logged-in browser. Exactly one credential field is set.
type Session struct {
	// Expires is milliseconds since the Unix epoch, as written by Date.now()
	// in 2.x. Keeping the unit is what makes the file interchangeable.
	Expires int64 `json:"expires"`

	PasswordHash string `json:"passwordHash,omitempty"`
	// User is set for a USERS_FILE login: the account, whose current entry
	// PasswordHash must still match. Empty for a PASSWORD login.
	User string `json:"user,omitempty"`

	OIDCSub string  `json:"oidcSub,omitempty"`
	Claims  *Claims `json:"claims,omitempty"`
	// IDToken is kept for RP-initiated logout's id_token_hint.
	IDToken string `json:"idToken,omitempty"`
	// OIDCSid is the OP's session id, used to match back-channel logout tokens.
	OIDCSid string `json:"oidcSid,omitempty"`
	// OIDCIssuer and OIDCClientID record which client minted an OIDC session
	// (5.1+). A session from an older file has neither, and is then held only
	// to "OIDC is still configured": an upgrade must not log anyone out.
	OIDCIssuer   string `json:"oidcIssuer,omitempty"`
	OIDCClientID string `json:"oidcClientId,omitempty"`
}

// IsOIDC reports whether the session came from an OIDC login.
func (s *Session) IsOIDC() bool { return s.OIDCSub != "" || s.Claims != nil }

// Methods is the set of sign-in methods the gate currently accepts. A session
// minted by a method that is no longer configured must stop working: when an
// app's SSO is turned off, its OIDC sessions would otherwise stay valid for the
// rest of their 30 days.
type Methods struct {
	// OIDC is on, with this client. Issuer is compared without a trailing "/".
	OIDC     bool
	Issuer   string
	ClientID string
	// Password: PASSWORD (or PASSWORD_FILE, or the generated password) is set.
	Password bool
	// Users: USERS_FILE is set.
	Users bool
}

// Admits reports whether sess was minted by a method in m. It only looks at
// the method; whether the password binding still matches is the gate's check.
// A fallback password session under OIDC is admitted: it expires on its own
// FALLBACK_SESSION_HOURS deadline.
func (m Methods) Admits(sess *Session) bool {
	switch {
	case sess.IsOIDC():
		if !m.OIDC {
			return false
		}
		if sess.OIDCIssuer != "" && strings.TrimRight(sess.OIDCIssuer, "/") != strings.TrimRight(m.Issuer, "/") {
			return false
		}
		if sess.OIDCClientID != "" && sess.OIDCClientID != m.ClientID {
			return false
		}
		return true
	case sess.PasswordHash != "" && sess.User != "":
		return m.Users
	case sess.PasswordHash != "":
		return m.Password
	}
	return false
}

// Prune drops every session that m does not admit and reports how many went,
// by kind. Run at boot, right after Open: the configuration only changes
// across a restart.
func (s *Store) Prune(m Methods) (oidc, password int) {
	s.Revoke(func(_ string, sess *Session) bool {
		if m.Admits(sess) {
			return false
		}
		if sess.IsOIDC() {
			oidc++
		} else {
			password++
		}
		return true
	})
	return oidc, password
}

func (s *Session) expired(nowMS int64) bool { return s.Expires < nowMS }

// Store is an in-memory map with write-through persistence.
type Store struct {
	mu       sync.RWMutex
	sessions map[string]*Session

	path string
	now  func() time.Time

	saveMu    sync.Mutex
	saveTimer *time.Timer
	closed    bool
}

// Open loads the store from path. A missing file is normal (most deployments
// do not mount /data); a corrupt one is logged and treated as empty rather
// than being allowed to stop the gate from booting.
func Open(path string, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	s := &Store{
		sessions: map[string]*Session{},
		path:     path,
		now:      now,
	}
	// Most deployments do not mount a volume at /data. Find that out once, at
	// boot, rather than failing on every debounced write for the life of the
	// process.
	if s.path != "" {
		if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
			log.Printf("[session] %s is not writable (%v) — sessions will be kept in memory only "+
				"and will not survive a restart; mount a volume at /data to persist them",
				filepath.Dir(s.path), err)
			s.path = ""
		}
	}
	s.load()
	return s
}

func (s *Store) nowMS() int64 { return s.now().UnixMilli() }

func (s *Store) load() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[session] cannot read %s (%v) — starting empty", s.path, err)
		}
		return
	}
	var onDisk map[string]*Session
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		log.Printf("[session] %s is corrupt (%v) — starting empty", s.path, err)
		return
	}

	nowMS := s.nowMS()
	var expired, orphaned int
	for id, sess := range onDisk {
		if sess == nil || sess.expired(nowMS) {
			expired++
			continue
		}
		// A session whose only credential was AUTH_HASH cannot be
		// re-validated now that the mechanism is gone.
		if sess.PasswordHash == "" && sess.OIDCSub == "" {
			orphaned++
			continue
		}
		s.sessions[id] = sess
	}
	log.Printf("[session] loaded %d session(s) from %s (%d expired, %d without a usable credential)",
		len(s.sessions), s.path, expired, orphaned)
}

// Get returns a live session. An expired one is removed and reported missing,
// so callers never have to check the deadline themselves.
func (s *Store) Get(id string) (*Session, bool) {
	if id == "" {
		return nil, false
	}
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if sess.expired(s.nowMS()) {
		s.Delete(id)
		return nil, false
	}
	return sess, true
}

// Create stores a session under a fresh 32-byte identifier.
func (s *Store) Create(sess *Session) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf)

	s.mu.Lock()
	s.sessions[id] = sess
	s.mu.Unlock()

	s.saveSoon()
	return id, nil
}

func (s *Store) Delete(id string) {
	s.mu.Lock()
	_, existed := s.sessions[id]
	delete(s.sessions, id)
	s.mu.Unlock()
	if existed {
		s.saveSoon()
	}
}

// Count reports live sessions, for the health endpoint.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

// Revoke deletes every session matching pred and returns how many went. Used
// by the control API and by back-channel logout.
func (s *Store) Revoke(pred func(id string, sess *Session) bool) int {
	s.mu.Lock()
	var gone int
	for id, sess := range s.sessions {
		if pred(id, sess) {
			delete(s.sessions, id)
			gone++
		}
	}
	s.mu.Unlock()
	if gone > 0 {
		s.saveSoon()
	}
	return gone
}

// Sweep drops expired sessions. Called hourly; Get also expires lazily, so this
// only reclaims memory for sessions nobody comes back for.
func (s *Store) Sweep() int {
	nowMS := s.nowMS()
	return s.Revoke(func(_ string, sess *Session) bool { return sess.expired(nowMS) })
}

// SweepEvery runs Sweep until ctx-like stop channel closes.
func (s *Store) SweepEvery(d time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if n := s.Sweep(); n > 0 {
				log.Printf("[session] swept %d expired session(s)", n)
			}
		}
	}
}

// saveSoon arms the debounce. The timer is cleared before the write runs, so a
// mutation that lands during the write schedules another pass rather than
// being swallowed.
func (s *Store) saveSoon() {
	if s.path == "" {
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.closed || s.saveTimer != nil {
		return
	}
	s.saveTimer = time.AfterFunc(saveDebounce, func() {
		s.saveMu.Lock()
		s.saveTimer = nil
		s.saveMu.Unlock()
		if err := s.Flush(); err != nil {
			log.Printf("[session] save failed: %v", err)
		}
	})
}

// Flush writes the store to disk now. Safe to call concurrently.
func (s *Store) Flush() error {
	if s.path == "" {
		return nil
	}
	s.mu.RLock()
	blob, err := json.Marshal(s.sessions)
	s.mu.RUnlock()
	if err != nil {
		return err
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sessions-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds

	// Session ids are bearer secrets: never leave them group- or world-readable.
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(blob); err != nil {
		tmp.Close()
		return err
	}
	// 2.x renamed without syncing, so a power cut could leave the rename
	// durable but the contents not.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

// Close stops the debounce timer and performs a final synchronous write. 2.x
// had no shutdown handler, so a pending 100 ms save was simply lost on stop.
func (s *Store) Close() error {
	s.saveMu.Lock()
	s.closed = true
	if s.saveTimer != nil {
		s.saveTimer.Stop()
		s.saveTimer = nil
	}
	s.saveMu.Unlock()
	return s.Flush()
}

// NewExpiry returns the Expires value for a session created now.
func (s *Store) NewExpiry(d time.Duration) int64 {
	return s.now().Add(d).UnixMilli()
}

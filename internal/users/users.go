// Package users is USERS_FILE: several username/password accounts for password
// mode, in the htpasswd format `htpasswd -nB` writes.
//
// Only bcrypt entries are accepted. htpasswd's other formats (MD5-crypt, SHA-1,
// crypt, plain) are weak or unsalted, and a gate in front of a service on the
// internet should not quietly accept them, so the file refuses to load.
//
// The file is re-read when it changes, at most every reloadEvery, so adding or
// removing an account needs no restart. A session is bound to the account's
// entry: changing a user's password or removing the user ends their sessions.
package users

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const reloadEvery = 2 * time.Second

// dummyHash is compared against when the username is unknown, so a wrong
// username costs the same bcrypt work as a wrong password.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("appshield-dummy"), bcrypt.DefaultCost)

type File struct {
	path string
	now  func() time.Time

	mu        sync.Mutex
	entries   map[string]string // user → bcrypt hash
	modTime   time.Time
	size      int64
	lastCheck time.Time
}

// Load reads path once and fails on any line it cannot accept. It is called at
// boot, so a typo stops the gate with the line number instead of locking
// everybody out at the first login.
func Load(path string, now func() time.Time) (*File, error) {
	if now == nil {
		now = time.Now
	}
	f := &File{path: path, now: now}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("USERS_FILE: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("USERS_FILE: %w", err)
	}
	entries, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("USERS_FILE %s: %w", path, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("USERS_FILE %s has no accounts", path)
	}
	f.entries, f.modTime, f.size, f.lastCheck = entries, st.ModTime(), st.Size(), now()
	return f, nil
}

// Parse reads `user:hash` lines. Blank lines and lines starting with # are
// skipped. A duplicate user is an error rather than last-one-wins: one of the
// two passwords would silently stop working.
func Parse(raw []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		user, hash, ok := strings.Cut(line, ":")
		if !ok || user == "" || hash == "" {
			return nil, fmt.Errorf("line %d: expected user:hash", n)
		}
		if !isBcrypt(hash) {
			return nil, fmt.Errorf("line %d (%s): only bcrypt hashes are accepted ($2y$/$2b$/$2a$); "+
				"create the entry with `htpasswd -nB %s`", n, user, user)
		}
		if _, dup := out[user]; dup {
			return nil, fmt.Errorf("line %d: user %q appears twice", n, user)
		}
		out[user] = hash
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func isBcrypt(h string) bool {
	if len(h) != 60 {
		return false
	}
	for _, p := range []string{"$2a$", "$2b$", "$2y$"} {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	return false
}

// Count is the number of accounts, for the boot banner.
func (f *File) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.entries)
}

// Verify checks a username and password. On success it returns the binding to
// store in the session.
func (f *File) Verify(user, pass string) (string, bool) {
	hash, ok := f.lookup(user)
	if !ok {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(pass))
		return "", false
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass)) != nil {
		return "", false
	}
	return binding(user, hash), true
}

// Binding is the current binding of user, or false if the account is gone. A
// session whose stored binding differs was opened with a password that has
// since changed.
func (f *File) Binding(user string) (string, bool) {
	hash, ok := f.lookup(user)
	if !ok {
		return "", false
	}
	return binding(user, hash), true
}

func binding(user, hash string) string {
	sum := sha256.Sum256([]byte("users-file\x00" + user + "\x00" + hash))
	return hex.EncodeToString(sum[:])
}

func (f *File) lookup(user string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloadLocked()
	hash, ok := f.entries[user]
	return hash, ok
}

// reloadLocked re-reads the file when its size or mtime changed. A file that
// has become unreadable or invalid keeps the last good accounts and logs why:
// a half-saved edit must not lock everybody out.
func (f *File) reloadLocked() {
	now := f.now()
	if now.Sub(f.lastCheck) < reloadEvery {
		return
	}
	f.lastCheck = now
	st, err := os.Stat(f.path)
	if err != nil {
		log.Printf("[users] cannot stat %s (%v) — keeping the %d account(s) loaded before", f.path, err, len(f.entries))
		return
	}
	if st.ModTime().Equal(f.modTime) && st.Size() == f.size {
		return
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		log.Printf("[users] cannot read %s (%v) — keeping the %d account(s) loaded before", f.path, err, len(f.entries))
		return
	}
	entries, err := Parse(raw)
	if err == nil && len(entries) == 0 {
		err = fmt.Errorf("no accounts")
	}
	// Remember this version either way, so an invalid file is reported once
	// and not on every check; the next save changes mtime and is read again.
	f.modTime, f.size = st.ModTime(), st.Size()
	if err != nil {
		log.Printf("[users] %s is invalid (%v) — keeping the %d account(s) loaded before", f.path, err, len(f.entries))
		return
	}
	f.entries = entries
	log.Printf("[users] reloaded %s: %d account(s)", f.path, len(entries))
}

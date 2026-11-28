package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMethodsAdmits(t *testing.T) {
	oidcOnly := Methods{OIDC: true, Issuer: "https://dex.example.com", ClientID: "app"}
	oidcFallback := Methods{OIDC: true, Issuer: "https://dex.example.com", ClientID: "app", Password: true}
	password := Methods{Password: true}
	usersOnly := Methods{Users: true}
	none := Methods{}

	legacyOIDC := &Session{OIDCSub: "u"}              // a 5.0 session: no issuer or client recorded
	claimsOnly := &Session{Claims: &Claims{Sub: "u"}} // OIDC, recognised by its claims
	newOIDC := &Session{OIDCSub: "u", OIDCIssuer: "https://dex.example.com/", OIDCClientID: "app"}
	otherClient := &Session{OIDCSub: "u", OIDCIssuer: "https://dex.example.com", OIDCClientID: "other"}
	otherIssuer := &Session{OIDCSub: "u", OIDCIssuer: "https://old.example.com", OIDCClientID: "app"}
	issuerOnly := &Session{OIDCSub: "u", OIDCIssuer: "https://dex.example.com"}
	pw := &Session{PasswordHash: "h"}
	account := &Session{PasswordHash: "h", User: "alice"}
	empty := &Session{}

	for _, tc := range []struct {
		name string
		m    Methods
		sess *Session
		want bool
	}{
		{"5.0 oidc session, oidc on", oidcOnly, legacyOIDC, true},
		{"5.0 oidc session, oidc off", password, legacyOIDC, false},
		{"5.0 oidc session, nothing configured", none, legacyOIDC, false},
		{"claims-only session is oidc", password, claimsOnly, false},
		{"claims-only session, oidc on", oidcOnly, claimsOnly, true},
		{"recorded client matches (trailing slash ignored)", oidcOnly, newOIDC, true},
		{"recorded client differs", oidcOnly, otherClient, false},
		{"recorded issuer differs", oidcOnly, otherIssuer, false},
		{"only issuer recorded, matches", oidcOnly, issuerOnly, true},
		{"recorded client, oidc off", password, newOIDC, false},
		{"password session, password set", password, pw, true},
		{"password fallback session under oidc+password", oidcFallback, pw, true},
		{"password session, oidc only", oidcOnly, pw, false},
		{"password session, users file only", usersOnly, pw, false},
		{"password session, nothing configured", none, pw, false},
		{"users file session, users file set", usersOnly, account, true},
		{"users file session, password only", password, account, false},
		{"no credential at all", Methods{OIDC: true, Password: true, Users: true}, empty, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.m.Admits(tc.sess); got != tc.want {
				t.Errorf("Admits = %v, want %v", got, tc.want)
			}
		})
	}
}

// A sessions.json written by 5.0: OIDC sessions carry no issuer or client id.
const v50Sessions = `{
  "pw":    {"expires": 1800000000000, "passwordHash": "abc123"},
  "acct":  {"expires": 1800000000000, "passwordHash": "$2y$hash", "user": "alice"},
  "oidc1": {"expires": 1800000000000, "oidcSub": "user-1",
            "claims": {"sub":"user-1","user":"alice","groups":["admins"]},
            "idToken": "eyJ.x.y", "oidcSid": "sid-1"},
  "oidc2": {"expires": 1800000000000, "oidcSub": "user-2"}
}`

func TestPruneFollowsConfiguredMethods(t *testing.T) {
	for _, tc := range []struct {
		name         string
		m            Methods
		wantOIDC     int
		wantPassword int
		kept         []string
	}{
		{"upgrade 5.0 to 5.1 with the same config logs nobody out",
			Methods{OIDC: true, Issuer: "https://dex.example.com", ClientID: "app", Password: true, Users: true},
			0, 0, []string{"pw", "acct", "oidc1", "oidc2"}},
		{"sso turned off, password set",
			Methods{Password: true}, 2, 1, []string{"pw"}},
		{"sso turned off, generated password",
			Methods{Password: true}, 2, 1, []string{"pw"}},
		{"oidc only: password sessions go",
			Methods{OIDC: true, Issuer: "https://dex.example.com", ClientID: "app"}, 0, 2, []string{"oidc1", "oidc2"}},
		{"oidc client changed: 5.0 sessions recorded none, so they stay",
			Methods{OIDC: true, Issuer: "https://other.example.com", ClientID: "new"}, 0, 2, []string{"oidc1", "oidc2"}},
		{"AUTH_MODE=none: everything goes", Methods{}, 2, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sessions.json")
			if err := os.WriteFile(path, []byte(v50Sessions), 0o600); err != nil {
				t.Fatal(err)
			}
			s := Open(path, fixedNow(nowMS))
			defer s.Close()

			o, p := s.Prune(tc.m)
			if o != tc.wantOIDC || p != tc.wantPassword {
				t.Errorf("Prune dropped %d oidc, %d password; want %d, %d", o, p, tc.wantOIDC, tc.wantPassword)
			}
			if s.Count() != len(tc.kept) {
				t.Errorf("Count = %d, want %d", s.Count(), len(tc.kept))
			}
			for _, id := range tc.kept {
				if _, ok := s.Get(id); !ok {
					t.Errorf("session %s should have been kept", id)
				}
			}
		})
	}
}

func TestPruneEnforcesRecordedClient(t *testing.T) {
	s, _ := newStore(t)
	same, _ := s.Create(&Session{Expires: nowMS + 1000, OIDCSub: "u", OIDCIssuer: "https://dex.example.com", OIDCClientID: "app"})
	other, _ := s.Create(&Session{Expires: nowMS + 1000, OIDCSub: "u", OIDCIssuer: "https://dex.example.com", OIDCClientID: "old"})
	legacy, _ := s.Create(&Session{Expires: nowMS + 1000, OIDCSub: "u"})

	o, p := s.Prune(Methods{OIDC: true, Issuer: "https://dex.example.com/", ClientID: "app"})
	if o != 1 || p != 0 {
		t.Errorf("Prune dropped %d oidc, %d password; want 1, 0", o, p)
	}
	if _, ok := s.Get(same); !ok {
		t.Error("the session of the configured client was dropped")
	}
	if _, ok := s.Get(other); ok {
		t.Error("a session of another client survived")
	}
	if _, ok := s.Get(legacy); !ok {
		t.Error("a session recording no client was dropped")
	}
}

// The new fields are additive: a 5.1 file still parses as 5.0 expects, and a
// session without them writes no empty keys.
func TestRecordedClientRoundTrips(t *testing.T) {
	s, path := newStore(t)
	s.Create(&Session{Expires: nowMS + 1000, OIDCSub: "u", OIDCIssuer: "https://dex.example.com", OIDCClientID: "app"})
	s.Create(&Session{Expires: nowMS + 1000, PasswordHash: "h"})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk map[string]map[string]any
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	var sawOIDC bool
	for _, sess := range onDisk {
		if _, ok := sess["oidcSub"]; ok {
			sawOIDC = true
			if sess["oidcIssuer"] != "https://dex.example.com" || sess["oidcClientId"] != "app" {
				t.Errorf("issuer/client not persisted: %v", sess)
			}
			continue
		}
		if _, ok := sess["oidcIssuer"]; ok {
			t.Errorf("a password session wrote an empty oidcIssuer: %v", sess)
		}
	}
	if !sawOIDC {
		t.Fatal("OIDC session not written")
	}

	again := Open(path, fixedNow(nowMS))
	defer again.Close()
	if again.Count() != 2 {
		t.Errorf("reloaded %d sessions, want 2", again.Count())
	}
}

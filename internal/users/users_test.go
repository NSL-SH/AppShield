package users

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func hash(t *testing.T, pw string) string {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func TestParse(t *testing.T) {
	h := hash(t, "x")
	// htpasswd -B writes $2y$; Go's bcrypt writes $2a$. Both must verify.
	y := "$2y$" + h[4:]
	got, err := Parse([]byte("# comment\n\nalice:" + h + "\nbob:" + y + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if bcrypt.CompareHashAndPassword([]byte(got["bob"]), []byte("x")) != nil {
		t.Error("a $2y$ hash did not verify")
	}
}

func TestParseRefuses(t *testing.T) {
	h := hash(t, "x")
	for name, in := range map[string]string{
		"md5":       "alice:$apr1$abc$def\n",
		"sha1":      "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
		"plain":     "alice:secret\n",
		"no colon":  "alice\n",
		"duplicate": "alice:" + h + "\nalice:" + h + "\n",
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := Parse([]byte("alice:secret\n"))
	if err == nil || !strings.Contains(err.Error(), "htpasswd -nB alice") {
		t.Errorf("the error should say how to make an entry: %v", err)
	}
}

func TestInvalidEditKeepsLastGoodAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(path, []byte("alice:"+hash(t, "pw")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_700_000_000, 0)
	f, err := Load(path, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("alice:oops-plain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(path, future, future)
	clock = clock.Add(5 * time.Second)

	if _, ok := f.Verify("alice", "pw"); !ok {
		t.Error("a broken edit locked out an existing account")
	}
}

func TestLoadRefusesEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	_ = os.WriteFile(path, []byte("# nobody\n"), 0o600)
	if _, err := Load(path, nil); err == nil {
		t.Error("an empty users file loaded")
	}
}

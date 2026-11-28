package config

import (
	"strings"
	"testing"
)

func TestLogoutRedirectURL(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    string
		wantErr string
	}{
		{"", "", ""},
		{"   ", "", ""},
		{"https://local-auth.example.com/logout", "https://local-auth.example.com/logout", ""},
		{" https://local-auth.example.com/logout ", "https://local-auth.example.com/logout", ""},
		{"http://192.168.1.10:9091/logout?rd=https%3A%2F%2Fapp.example.com", "http://192.168.1.10:9091/logout?rd=https%3A%2F%2Fapp.example.com", ""},
		{"https://auth.example.com", "https://auth.example.com", ""},
		{"/logout", "", "must be an absolute http(s) URL"},
		{"local-auth.example.com/logout", "", "must be an absolute http(s) URL"},
		{"javascript:alert(1)", "", "must be an absolute http(s) URL"},
		{"ftp://local-auth.example.com/logout", "", "must be an absolute http(s) URL"},
		{"https://", "", "must be an absolute http(s) URL"},
		{"https://user:s3cr3t@local-auth.example.com/logout", "", "must not contain credentials"},
		{"https://user@local-auth.example.com/logout", "", "must not contain credentials"},
		{"https://local auth.example.com/", "", "must be an absolute http(s) URL"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			for mode, kv := range map[string]map[string]string{
				"password": base(map[string]string{"PASSWORD": "pw", "LOGOUT_REDIRECT_URL": tc.value}),
				"oidc":     static(map[string]string{"LOGOUT_REDIRECT_URL": tc.value}),
			} {
				c, _, err := Load(env(kv), "myapp")
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "LOGOUT_REDIRECT_URL") {
						t.Errorf("%s: err = %v, want one naming LOGOUT_REDIRECT_URL and %q", mode, err, tc.wantErr)
					}
					if err != nil && strings.Contains(err.Error(), "s3cr3t") {
						t.Errorf("%s: the error echoes the credentials: %v", mode, err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s: Load: %v", mode, err)
				}
				if c.LogoutRedirectURL != tc.want {
					t.Errorf("%s: LogoutRedirectURL = %q, want %q", mode, c.LogoutRedirectURL, tc.want)
				}
			}
		})
	}
}

func TestSessionMethods(t *testing.T) {
	for _, tc := range []struct {
		name string
		kv   map[string]string
		want string // oidc/password/users flags
	}{
		{"oidc only", static(nil), "oidc"},
		{"oidc + password fallback", static(map[string]string{"PASSWORD": "pw"}), "oidc,password"},
		{"oidc + users file", static(map[string]string{"USERS_FILE": "/u"}), "oidc,users"},
		{"password", base(map[string]string{"PASSWORD": "pw"}), "password"},
		{"users file", base(map[string]string{"USERS_FILE": "/u"}), "users"},
		{"none", base(map[string]string{"AUTH_MODE": "none"}), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := load(t, tc.kv)
			m := c.SessionMethods()
			var got []string
			if m.OIDC {
				got = append(got, "oidc")
				if m.Issuer != c.IssuerURL || m.ClientID != "app" {
					t.Errorf("client = %q/%q", m.Issuer, m.ClientID)
				}
			}
			if m.Password {
				got = append(got, "password")
			}
			if m.Users {
				got = append(got, "users")
			}
			if strings.Join(got, ",") != tc.want {
				t.Errorf("methods = %v, want %s", got, tc.want)
			}
		})
	}
}

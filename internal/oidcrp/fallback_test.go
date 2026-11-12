package oidcrp

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// With a fallback password the unavailable page offers it, pointed back at
// where the login was going; without one it does not mention a password.
func TestUnavailablePageOffersTheFallbackPassword(t *testing.T) {
	op := newFakeOP(t)
	reg := newFakeRegistrar(t, op)
	reg.unavailable.Store(&map[string]any{"error": "login_unavailable"})

	_, _, mux := newClient(t, reg, map[string]string{"PASSWORD": "pw"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, request("GET", "/AppShield/sso/login?redirect=%2Fdash%3Fa%3D1"))
	body := assertUnavailablePage(t, rec)
	if !strings.Contains(body, `href="/AppShield/login?redirect=%2Fdash%3Fa%3D1"`) {
		t.Errorf("want a password link back to the target:\n%s", body)
	}

	_, _, mux = newClient(t, reg, nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, request("GET", "/AppShield/sso/login"))
	if body := assertUnavailablePage(t, rec); strings.Contains(body, "app password") {
		t.Error("no fallback password is configured, yet the page offers one")
	}
}

// A foreign redirect target never reaches the password link.
func TestFallbackLinkKeepsRedirectsOnSite(t *testing.T) {
	op := newFakeOP(t)
	reg := newFakeRegistrar(t, op)
	reg.unavailable.Store(&map[string]any{"error": "login_unavailable"})
	_, _, mux := newClient(t, reg, map[string]string{"PASSWORD": "pw"})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, request("GET", "/AppShield/sso/login?redirect=https%3A%2F%2Fevil.example%2F"))
	body := assertUnavailablePage(t, rec)
	// (The page's own retry URL repeats the request; that is harmless, since
	// it re-enters the login, which sanitizes the target again.)
	if !strings.Contains(body, `href="/AppShield/login?redirect=%2F"`) || strings.Contains(body, `href="/AppShield/login?redirect=https`) {
		t.Errorf("the off-site target reached the password link:\n%s", body)
	}
}

func TestAvailable(t *testing.T) {
	op := newFakeOP(t)
	reg := newFakeRegistrar(t, op)
	c, _, _ := newClient(t, reg, nil)
	clk := newTestClock()
	c.now = clk.Now

	if !c.Available(request("GET", "/AppShield/login")) {
		t.Error("registrar and OP are up, want available")
	}
	op.down.Store(true)
	clk.Advance(probeTTL + 1)
	if c.Available(request("GET", "/AppShield/login")) {
		t.Error("the OP is down, want unavailable")
	}
	reg.failNext.Store(true)
	op.down.Store(false)
	clk.Advance(failureBackoff)
	if c.Available(request("GET", "/AppShield/login")) {
		t.Error("the registrar failed, want unavailable")
	}
	clk.Advance(failureBackoff)
	if !c.Available(request("GET", "/AppShield/login")) {
		t.Error("everything is back, want available")
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

// 4.15.0: an AI retrying an old pass must not lock the owner out of the dashboard.
func TestAuth415OwnerNotLockedOutByOldPasses(t *testing.T) {
	hub, err := NewServerHub(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	tt, err := hub.EnsureTenants([]string{"owner@example.org"}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := hub.GetBoard(tt[0].Entry.BoardID)
	if err != nil {
		t.Fatal(err)
	}
	keys := tt[0].Tokens
	h := buildHubHandler(hub, "https://example.org")
	call := func(bearer, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://example.org/b/"+b.boardID+"/api/auth/whoami", nil)
		req.RemoteAddr = "203.0.113.7:5000"
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: secureCookieName, Value: cookie})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// An invalid session cookie on an unblocked address is a plain 401.
	if w := call("", "sess1|"+b.boardID+"|1|9999999999|forged"); w.Code != http.StatusUnauthorized {
		t.Fatalf("forged session: %d", w.Code)
	}
	// A revoked pass is a known credential, not a guess: it never counts toward the block.
	if _, err := b.RevokeToken("chatgpt"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		w := call(keys["chatgpt"], "")
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "revoked") {
			t.Fatalf("retry %d of a revoked pass: %d %s", i, w.Code, w.Body.String())
		}
	}
	if w := call(keys["admin"], ""); w.Code != http.StatusOK {
		t.Fatalf("revoked-pass retries blocked the address: %d", w.Code)
	}

	// Guessing still blocks the address for tokens, with a reason and Retry-After.
	for i := 0; i < 10; i++ {
		call("ab_not_a_real_pass", "")
	}
	w := call(keys["admin"], "")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "AUTH_RATE_LIMITED") {
		t.Fatalf("guessing did not block tokens: %d %q %s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}

	// The owner's signed browser session still works from the blocked address.
	if w := call("", hub.signBrowserSession(b.boardID, true)); w.Code != http.StatusOK {
		t.Fatalf("owner session locked out: %d %s", w.Code, w.Body.String())
	}
	// A forged or expired session cookie gets nothing, and on a blocked address it sees the
	// same pause as everything else.
	if w := call("", "sess1|"+b.boardID+"|1|9999999999|forged"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("forged session on a blocked address: %d", w.Code)
	}
}

func TestAuth415DashboardShowsPause(t *testing.T) {
	page := buildDashboardHTML("https://example.org", "", "")
	for _, want := range []string{
		"if (who.status === 429)",
		"showGate(authPausedText(",
		`who.textContent = "Sign in";`,
		`who.setAttribute("role", "button");`,
		"Sign-in is paused for this network",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}
}

// #428: the pause text uses Retry-After when present and never invents a time when it is absent.
func TestAuth415PauseTextFallback(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	page := buildDashboardHTML("https://example.org", "", "")
	i, j := strings.Index(page, "/*AUTH415-BEGIN*/"), strings.Index(page, "function signedOutPill")
	if i < 0 || j < i {
		t.Fatal("AUTH415 block missing")
	}
	script := page[i:j] + `
const out=[authPausedText("1800"),authPausedText(null),authPausedText(""),authPausedText("abc"),authPausedText("0")];
console.log(JSON.stringify(out));`
	raw, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if !strings.Contains(out[0], "about 30 minutes (until ") {
		t.Errorf("with header: %q", out[0])
	}
	for _, s := range out[1:] {
		if strings.Contains(s, "until") || strings.Contains(s, "about 1 minute") || !strings.Contains(s, "up to 30 minutes") {
			t.Errorf("without header: %q", s)
		}
	}
}

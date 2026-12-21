package main

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// 4.15.1: an owner lifts only the sign-in blocks their own board caused.
func TestAuth4151ClearBlocksForOwnBoardOnly(t *testing.T) {
	l := NewAuthLimiter()
	for i := 0; i < 10; i++ {
		l.RecordFailure("198.51.100.1", "bA")
		l.RecordFailure("198.51.100.2", "bA")
		l.RecordFailure("198.51.100.2", "bB") // failed against two boards
		l.RecordFailure("198.51.100.3", "")
	}
	if l.Allow("198.51.100.1") || l.Allow("198.51.100.2") || l.Allow("198.51.100.3") {
		t.Fatal("ten failures should block each address")
	}
	if n := l.BlockedForBoard("bA"); n != 1 {
		t.Fatalf("bA sees %d blocks, want 1 (the mixed and unattributed ones are not its own)", n)
	}
	if n := l.ClearForBoard("bB"); n != 0 {
		t.Fatalf("bB cleared %d", n)
	}
	if n := l.ClearForBoard(""); n != 0 {
		t.Fatalf("empty board cleared %d", n)
	}
	if n := l.ClearForBoard("bA"); n != 1 || !l.Allow("198.51.100.1") {
		t.Fatalf("bA clear: %d", n)
	}
	if l.Allow("198.51.100.2") || l.Allow("198.51.100.3") {
		t.Fatal("blocks shared with another board, or with no board, must stay until they expire")
	}
	// The cleared address starts a fresh count.
	for i := 0; i < 9; i++ {
		l.RecordFailure("198.51.100.1", "bA")
	}
	if !l.Allow("198.51.100.1") {
		t.Fatal("old failures were not forgotten on clear")
	}
}

func TestAuth4151ClearBlockEndpoint(t *testing.T) {
	hub, err := NewServerHub(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	tt, err := hub.EnsureTenants([]string{"owner@example.org"}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	id, keys := tt[0].Entry.BoardID, tt[0].Tokens
	h := buildHubHandler(hub, "https://example.org")
	call := func(method, path, bearer, ip string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://example.org"+path, strings.NewReader("{}"))
		req.RemoteAddr = ip + ":5000"
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for i := 0; i < 10; i++ {
		call("GET", "/b/"+id+"/api/auth/whoami", "ab_"+id+"_x_guess", "203.0.113.9")
	}
	if w := call("GET", "/b/"+id+"/api/auth/whoami", keys["chatgpt"], "203.0.113.9"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("address should be blocked: %d", w.Code)
	}
	if w := call("GET", "/b/"+id+"/api/auth-blocks", keys["chatgpt"], "203.0.113.20"); w.Code != http.StatusForbidden {
		t.Fatalf("an agent must not see or clear blocks: %d", w.Code)
	}
	w := call("GET", "/b/"+id+"/api/auth-blocks", keys["admin"], "203.0.113.20")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"blocked":1`) || strings.Contains(w.Body.String(), "203.0.113") {
		t.Fatalf("count: %d %s", w.Code, w.Body.String())
	}
	if w := call("POST", "/b/"+id+"/api/auth-blocks", keys["admin"], "203.0.113.20"); w.Code != 200 || !strings.Contains(w.Body.String(), `"cleared":1`) {
		t.Fatalf("clear: %d %s", w.Code, w.Body.String())
	}
	if w := call("GET", "/b/"+id+"/api/auth/whoami", keys["chatgpt"], "203.0.113.9"); w.Code != http.StatusOK {
		t.Fatalf("cleared address still blocked: %d", w.Code)
	}
	// The agent guide is served from the binary.
	if w := call("GET", "/agents.md", "", "203.0.113.30"); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/markdown") || w.Body.Len() < 200 {
		t.Fatalf("/agents.md: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
}

// G1/G2: a deleted pass leaves a tombstone, is never listed, and is answered as inactive with
// retry:false instead of counting as a guess.
func TestAuth4151DeletedPassIsTombstoned(t *testing.T) {
	f := setup(t)
	change(t, f, agentChange{Action: "delete"})
	s := f.request(t, "admin", "GET", "/api/agents", "", 200)
	if strings.Contains(s, f.agent.ID) {
		t.Fatal("a deleted agent is still listed")
	}
	_, err := f.b.VerifyToken(f.keys["chatgpt"])
	if !isInactiveToken(err) {
		t.Fatalf("deleted pass should be inactive, got %v", err)
	}
	body := inactiveTokenBody(err)
	if body["code"] != "CREDENTIAL_REVOKED" || body["retry"] != false {
		t.Fatalf("body %v", body)
	}
	// Later saves keep the tombstone.
	if err := f.b.withLock(true, func() error {
		l, e := f.b.loadAgentsUnlocked()
		if e != nil {
			return e
		}
		return f.b.saveAgentsUnlocked(l)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.VerifyToken(f.keys["chatgpt"]); !isInactiveToken(err) {
		t.Fatalf("tombstone lost on a later save: %v", err)
	}
	exp := inactiveTokenBody(inactiveTokenError("temporary session pass expired"))
	if exp["code"] != "CREDENTIAL_EXPIRED" {
		t.Fatalf("expired code %v", exp)
	}
}

// The page: the picker fits, nothing points at the repository or a named password manager,
// and the Simple/Power switch is gone.
func TestAuth4151PageShape(t *testing.T) {
	page := buildDashboardHTML("https://example.org", "b0123456789", "")
	for _, want := range []string{
		"#cp-pick {display:flex;flex-wrap:wrap;", "#cp-pick select {flex:1 1 12rem;min-width:0;max-width:100%;",
		`new Option("Choose a thread…","")`, "function applyPick()", `id="btn-clear-blocks"`, `"/api/auth-blocks"`,
		`location.origin + "/agents.md`, "If sign-in fails 3 times, stop", "function drawerShown(dr)", `e.key !== "Escape"`,
		`if (data.type === "policy") {invalidatePlans();refreshImageAudience();loadPolicy();}`, `hook.dataset.dirty !== "1"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	for _, gone := range []string{"raw.githubusercontent", "1Password", "btn-mode-power", "Switch Simple / Power"} {
		if strings.Contains(page, gone) {
			t.Errorf("page still has %q", gone)
		}
	}
	if regexp.MustCompile(`#cp-pick select \{flex:1;`).MatchString(page) {
		t.Error("old picker rule")
	}
}

// 4.15.2: on a phone nothing in the bar, the agent status or the thread title is cut off.
func TestUX4152PhoneLayout(t *testing.T) {
	page := buildDashboardHTML("https://example.org", "b0123456789", "")
	i := strings.Index(page, "/*UX4152")
	if i < 0 {
		t.Fatal("phone block missing")
	}
	block := page[i : i+strings.Index(page[i:], "/*IMG413*/")]
	for _, want := range []string{
		"@media (max-width:700px)", ".bar-tools {display:contents;}", ".header-inner {flex-wrap:wrap;",
		`#needs-ok-chip::after {content:" OK"`, `#requests-chip::after {content:" open"`,
		".checkin-chip {flex-wrap:wrap;border-radius:12px;", ".checkin-chip .ci-ask {order:1;",
		".thread-box .thread-head>div:first-child {flex-wrap:wrap!important;overflow:visible;",
		".bar-pop {position:fixed;left:8px;right:8px;", "padding-bottom:84px",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("phone block is missing %q", want)
		}
	}
	if !strings.Contains(page, `aria-label="Needs your OK: `) && !strings.Contains(page, `"Needs your OK: "`) {
		t.Log("needs-ok aria-label is set at runtime")
	}
}

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// 4.16.0: browser sign-in extension and the all-topics review queue.

func ux416Hub(t *testing.T) (*ServerHub, *Board, http.Handler) {
	t.Helper()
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
	return hub, b, buildHubHandler(hub, "https://example.org")
}

func ux416Call(h http.Handler, b *Board, method, path, cookie string, csrf bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://example.org/b/"+b.boardID+path, strings.NewReader("{}"))
	req.RemoteAddr = "203.0.113.9:5000"
	req.Header.Set("Content-Type", "application/json")
	if csrf {
		req.Header.Set("X-Switchboard-CSRF", "1")
	}
	req.AddCookie(&http.Cookie{Name: secureCookieName, Value: cookie})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func ux416Cookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == secureCookieName {
			return c
		}
	}
	t.Fatal("no session cookie set")
	return nil
}

func TestUX416ExtendBrowserSession(t *testing.T) {
	hub, b, h := ux416Hub(t)
	start := time.Now()
	cookie := hub.signBrowserSession(b.boardID, true)
	if !strings.HasPrefix(cookie, "sess2|") {
		t.Fatalf("new sign-ins use sess2: %q", cookie)
	}
	// whoami reports both the end and the 30-day limit.
	var who struct {
		Exp   string `json:"session_expires_at"`
		Limit string `json:"session_limit_at"`
	}
	w := ux416Call(h, b, http.MethodGet, "/api/auth/whoami", cookie, false)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &who) != nil || who.Exp == "" || who.Limit == "" {
		t.Fatalf("whoami %d %s", w.Code, w.Body)
	}
	// Without the CSRF header the extension is refused.
	if w := ux416Call(h, b, http.MethodPost, "/api/auth/extend", cookie, false); w.Code != http.StatusForbidden {
		t.Fatalf("no CSRF: %d", w.Code)
	}
	// 14 days, then 21, 28, and the 30-day cap; one more is AT_LIMIT and leaves the cookie alone.
	for i, days := range []int{21, 28, 30} {
		w := ux416Call(h, b, http.MethodPost, "/api/auth/extend", cookie, true)
		if w.Code != 200 {
			t.Fatalf("extend %d: %d %s", i, w.Code, w.Body)
		}
		c := ux416Cookie(t, w)
		s, ok := hub.parseBrowserSession(c.Value)
		want := start.Add(time.Duration(days) * 24 * time.Hour).Unix()
		if !ok || s.Exp < want-5 || s.Exp > want+5 || s.SignIn < start.Unix()-5 || !s.Owner {
			t.Fatalf("extend %d: %+v ok=%v want exp≈%d", i, s, ok, want)
		}
		if c.MaxAge < int(s.Exp-time.Now().Unix())-5 || c.MaxAge > int(s.Exp-time.Now().Unix())+5 {
			t.Fatalf("cookie MaxAge %d does not match expiry", c.MaxAge)
		}
		cookie = c.Value
	}
	w = ux416Call(h, b, http.MethodPost, "/api/auth/extend", cookie, true)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "AT_LIMIT") || len(w.Result().Cookies()) != 0 {
		t.Fatalf("at limit: %d %s", w.Code, w.Body)
	}
}

func TestUX416LegacyAndForgedSessions(t *testing.T) {
	hub, b, h := ux416Hub(t)
	sign := func(payload string) string {
		mac := hmac.New(sha256.New, hub.cookieHMACKey)
		mac.Write([]byte(payload))
		return payload + "|" + hex.EncodeToString(mac.Sum(nil))
	}
	exp := time.Now().Add(2 * time.Hour).Unix()
	// A 4.15 cookie still signs in; its sign-in time is taken as 14 days before its expiry,
	// so it can be extended to 16 days after that, not 30 days from now.
	legacy := sign(fmt.Sprintf("sess1|%s|1|%d", b.boardID, exp))
	if w := ux416Call(h, b, http.MethodGet, "/api/auth/whoami", legacy, false); w.Code != 200 {
		t.Fatalf("legacy whoami %d", w.Code)
	}
	w := ux416Call(h, b, http.MethodPost, "/api/auth/extend", legacy, true)
	if w.Code != 200 {
		t.Fatalf("legacy extend %d %s", w.Code, w.Body)
	}
	s, ok := hub.parseBrowserSession(ux416Cookie(t, w).Value)
	if want := exp + 7*24*3600; !ok || s.Exp != want || s.SignIn != exp-14*24*3600 {
		t.Fatalf("legacy extended %+v want exp %d", s, want)
	}
	// A sess2 cookie whose sign-in time was moved later fails its signature.
	good := hub.signSession(browserSession{BoardID: b.boardID, Owner: true, Exp: exp, SignIn: exp - 3600})
	parts := strings.Split(good, "|")
	parts[4] = fmt.Sprint(exp)
	if w := ux416Call(h, b, http.MethodPost, "/api/auth/extend", strings.Join(parts, "|"), true); w.Code != http.StatusUnauthorized {
		t.Fatalf("tampered sign-in time: %d", w.Code)
	}
	// Sign-in after expiry is malformed even when signed.
	if _, ok := hub.parseBrowserSession(hub.signSession(browserSession{BoardID: b.boardID, Exp: exp, SignIn: exp + 1})); ok {
		t.Fatal("sign-in after expiry accepted")
	}
	// An expired session is refused.
	if _, ok := hub.parseBrowserSession(hub.signSession(browserSession{BoardID: b.boardID, Exp: time.Now().Unix() - 1, SignIn: 1})); ok {
		t.Fatal("expired session accepted")
	}
}

func TestUX416ExtendNeedsBrowserSession(t *testing.T) {
	f := setup(t)
	// A bearer token (an AI's or the owner's key) is not a browser sign-in.
	if out := f.request(t, "admin", "POST", "/api/auth/extend", "{}", 400); !strings.Contains(out, "signed-in browser") {
		t.Fatalf("admin bearer: %s", out)
	}
	f.request(t, "chatgpt", "POST", "/api/auth/extend", "{}", 400)
}

func TestUX416ReviewQueue(t *testing.T) {
	f := setup(t)
	pol := f.b.GetPolicy()
	pol.ScanPII = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	root := f.post(t, 0)
	q1 := heldDraft(t, f, "Reach me at a@example.com about the plan.", root.ThreadID, root.ID)
	q2 := heldDraft(t, f, "Or b@example.com works too.", root.ThreadID, root.ID)
	var got struct {
		Items []struct {
			QID      int    `json:"qid"`
			Room     string `json:"room"`
			ThreadID int    `json:"thread_id"`
			Sender   string `json:"sender"`
			Content  string `json:"content"`
		} `json:"items"`
	}
	out := f.request(t, "admin", "GET", "/api/quarantine/queue", "", 200)
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 || got.Items[0].QID != q1.QID || got.Items[1].QID != q2.QID || got.Items[0].Room != "general" ||
		got.Items[0].ThreadID != root.ThreadID || got.Items[0].Sender != "chatgpt" {
		t.Fatalf("queue %s", out)
	}
	// The queue carries only what is needed to find each post: never the draft text.
	if strings.Contains(out, "example.com") || got.Items[0].Content != "" {
		t.Fatalf("queue leaks draft text: %s", out)
	}
	f.request(t, "chatgpt", "GET", "/api/quarantine/queue", "", 403)
	f.request(t, "admin", "POST", "/api/quarantine/queue", "", 405)
}

// Extending a session with no end date must not give it one (it would shorten a permanent key).
func TestUX416ExtendKeepsNoExpiry(t *testing.T) {
	f := setup(t)
	before, _ := f.b.loadAgentsUnlocked()
	var id string
	for _, a := range before {
		if a.Agent == "chatgpt" && a.Role != "admin" {
			if a.ExpiresAt != "" {
				t.Skip("fixture key has an end date")
			}
			id = a.ID
		}
	}
	if id == "" {
		t.Fatal("no chatgpt session")
	}
	if _, err := f.b.manageAgent(f.admin, agentChange{ID: id, Action: "extend", Hours: 168}); err != nil {
		t.Fatal(err)
	}
	after, _ := f.b.loadAgentsUnlocked()
	for _, a := range after {
		if a.ID == id && (a.ExpiresAt != "" || a.LastActive == "") {
			t.Fatalf("extend changed a no-expiry key: expires %q, last active %q", a.ExpiresAt, a.LastActive)
		}
	}
}

// TestUX416ExtendReportInNode: the extension message states what really happened (#797).
func TestUX416ExtendReportInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	i, j := strings.Index(page, "/*UX416R-BEGIN*/"), strings.Index(page, "/*UX416R-END*/")
	if i < 0 || j < i {
		t.Fatal("helper block missing")
	}
	script := page[i:j] + `
const H=3600000, now=Date.UTC(2027,0,1), fmt=function(ms){return new Date(ms).toISOString().slice(0,16);};
const iso=function(ms){return new Date(ms).toISOString();};
const agents=[
  {id:"idle", agent:"chatgpt-3", expires_at:"", idle_end:iso(now+2*H)},
  {id:"dated", agent:"gemini-1", expires_at:iso(now+170*H), idle_end:iso(now+300*H)}];
const out={
  idle: UX416R.report([{kind:"agent",id:"idle",name:"chatgpt-3",ok:true}], agents, now, fmt),
  dated: UX416R.report([{kind:"agent",id:"dated",name:"gemini-1",ok:true}], agents, now, fmt),
  week: UX416R.report([{kind:"browser",ok:true,before:now+H,after:now+H+168*H}], agents, now, fmt),
  capped: UX416R.report([{kind:"browser",ok:true,before:now+H,after:now+49*H}], agents, now, fmt),
  limit: UX416R.report([{kind:"browser",ok:false,code:"AT_LIMIT"}], agents, now, fmt),
  failed: UX416R.report([{kind:"browser",ok:false,code:""},{kind:"agent",id:"dated",name:"gemini-1",ok:false}], agents, now, fmt),
  noreload: UX416R.report([{kind:"agent",id:"dated",name:"gemini-1",ok:true},{kind:"browser",ok:true,before:now+H,after:now+H+168*H}], null, now, fmt),
  labelDated: UX416R.label([{kind:"browser",canExtend:true,week:true},{kind:"agent",canExtend:true,dated:true,week:true}]),
  labelUpTo: UX416R.label([{kind:"browser",canExtend:true,week:false},{kind:"agent",canExtend:true,dated:true,week:true}]),
  // Day 28 of 30: only 48 h left before the limit.
  weekCapped: String(UX416R.fullWeek({kind:"browser",exp:now+H,limit:now+49*H}, now)),
  weekRoom: String(UX416R.fullWeek({kind:"browser",exp:now+H,limit:now+400*H}, now)),
  // Dated agent, 1 h left, 2 h idle limit: it ends 2 h from now, not a week.
  weekIdle: String(UX416R.fullWeek({kind:"agent",expires_at:iso(now+H),idle_hours:2}, now)),
  weekLongIdle: String(UX416R.fullWeek({kind:"agent",expires_at:iso(now+H),idle_hours:24*30}, now)),
  weekNoIdle: String(UX416R.fullWeek({kind:"agent",expires_at:iso(now+H),idle_hours:0}, now)),
  weekUndated: String(UX416R.fullWeek({kind:"agent",expires_at:"",idle_hours:2}, now)),
  rows: JSON.stringify(UX416R.rows([
    {kind:"browser",at:now+H,canExtend:true,exp:now+H,limit:now+49*H},
    {kind:"agent",name:"gemini-1",at:now+H,expires_at:iso(now+H),idle_hours:0},
    {kind:"agent",name:"gemini-1",at:now+2*H,expires_at:iso(now+2*H),idle_hours:2},
    {kind:"agent",name:"chatgpt-3",at:now+2*H,expires_at:"",idle_hours:2}], now, fmt)),
  rowLimit: UX416R.effect({kind:"browser",at:now+H,canExtend:false,exp:now+H,limit:now+H}, now, fmt),
  labelIdle: UX416R.label([{kind:"agent",canExtend:true,dated:false}]),
  labelMixed: UX416R.label([{kind:"browser",canExtend:true},{kind:"agent",canExtend:true,dated:false}])};
console.log(JSON.stringify(out));`
	raw, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	want := map[string]string{
		// No end date: only the idle timer restarts, and the real 2-hour deadline is shown.
		"idle":   "Extended chatgpt-3 (idle timer restarted, now ends 2027-01-01T02:00).",
		"dated":  "Extended gemini-1 to 2027-01-08T02:00.",
		"week":   "Extended your sign-in to 2027-01-08T01:00.",
		"capped": "Extended your sign-in to 2027-01-03T01:00 (its 30-day limit).",
		"limit":  "Could not extend your sign-in (it is at its 30-day limit).",
		// Any other failure never claims the 30-day limit.
		"failed": "Could not extend your sign-in, gemini-1.",
		// The agent list failed to reload: confirm without a stale time, and say times will follow.
		"noreload":     "Extended gemini-1; your sign-in to 2027-01-08T01:00. The new times could not be loaded; they will show after the next refresh.",
		"labelDated":   "Extend all by 1 week",
		"labelUpTo":    "Extend all by up to 1 week",
		"weekCapped":   "false",
		"weekRoom":     "true",
		"weekIdle":     "false",
		"weekLongIdle": "true",
		"weekNoIdle":   "true",
		"weekUndated":  "false",
		// One row per item; the second gemini-1 session is numbered; each says what the click does.
		"rows": `[{"what":"Your sign-in","when":"ends 2027-01-01T01:00","effect":"to 2027-01-03T01:00 (30-day limit)"},` +
			`{"what":"gemini-1 (session 1)","when":"ends 2027-01-01T01:00","effect":"+1 week, to 2027-01-08T01:00"},` +
			`{"what":"gemini-1 (session 2)","when":"ends 2027-01-01T02:00","effect":"to 2027-01-01T02:00 (idle limit)"},` +
			`{"what":"chatgpt-3","when":"ends 2027-01-01T02:00","effect":"idle timer restarts, to 2027-01-01T02:00"}]`,
		"rowLimit":   "30-day limit reached: sign in again after 2027-01-01T01:00",
		"labelIdle":  "Extend all",
		"labelMixed": "Extend all",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q\nwant %q", k, got[k], w)
		}
	}
}

// 4.16.1: one-click extension of all expired AI sessions (leaves active and revoked sessions untouched).
func TestUX4161ExtendAllExpired(t *testing.T) {
	f := setup(t)
	s, err := f.b.IssueSessionBatch("gemini", []string{"a", "b", "c"}, 3, 24, 0, "general")
	if err != nil || len(s) != 3 {
		t.Fatalf("mint batch: %v %v", err, s)
	}
	idA := s[0]["id"].(string)
	idB := s[1]["id"].(string)
	idC := s[2]["id"].(string)
	tokA := s[0]["token"].(string)
	tokB := s[1]["token"].(string)
	tokC := s[2]["token"].(string)

	// Expire A and B, revoke C, and keep existing active fixtures active.
	if _, err := f.b.manageAgent(f.admin, agentChange{ID: idA, Action: "expire"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.manageAgent(f.admin, agentChange{ID: idB, Action: "expire"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.manageAgent(f.admin, agentChange{ID: idC, Action: "expire"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.manageAgent(f.admin, agentChange{ID: idC, Action: "revoke"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.VerifyToken(tokA); !isInactiveToken(err) {
		t.Fatalf("tokA should be expired: %v", err)
	}
	// Non-admin is forbidden.
	f.request(t, "chatgpt", "POST", "/api/agents", `{"action":"extend_expired","hours":168}`, 403)

	// One click extends both expired non-revoked sessions by 168h, leaving C revoked.
	out := f.request(t, "admin", "POST", "/api/agents", `{"action":"extend_expired","hours":168}`, 200)
	var resp struct {
		OK            bool `json:"ok"`
		ExtendedCount int  `json:"extended_count"`
		Extended      []struct {
			ID        string `json:"id"`
			Agent     string `json:"agent"`
			ExpiresAt string `json:"expires_at"`
		} `json:"extended"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal %s: %v", out, err)
	}
	if !resp.OK || resp.ExtendedCount != 2 || len(resp.Extended) != 2 {
		t.Fatalf("unexpected extend_expired response: %s", out)
	}
	if _, err := f.b.VerifyToken(tokA); err != nil {
		t.Fatalf("tokA should work after extend_expired: %v", err)
	}
	if _, err := f.b.VerifyToken(tokB); err != nil {
		t.Fatalf("tokB should work after extend_expired: %v", err)
	}
	if _, err := f.b.VerifyToken(tokC); !isInactiveToken(err) {
		t.Fatalf("revoked tokC must stay revoked: %v", err)
	}
	// Clicking again immediately is a clean 0-count no-op.
	out2 := f.request(t, "admin", "POST", "/api/agents", `{"action":"extend_expired","hours":168}`, 200)
	if !strings.Contains(out2, `"extended_count":0`) {
		t.Fatalf("second extend_expired should extend 0: %s", out2)
	}
}

func TestUX4161ExpiredBannerInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	for _, want := range []string{
		`id="ta-extend-expired"`,
		`data-extend-expired`,
		`action:"extend_expired"`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("dashboard missing %q", want)
		}
	}
	i, j := strings.Index(page, "/*UX416R-BEGIN*/"), strings.Index(page, "/*UX416R-END*/")
	if i < 0 || j < i {
		t.Fatal("UX416R block missing")
	}
	script := page[i:j] + `
const H=3600000, now=Date.UTC(2027,0,5), fmt=function(ms){return new Date(ms).toISOString().slice(0,16);};
const iso=function(ms){return new Date(ms).toISOString();};
const exp1={kind:"agent", name:"claude-1", expired:true, at:now-10*H, canExtend:true, dated:true, expires_at:iso(now-10*H), idle_hours:168, week:true};
const exp2={kind:"agent", name:"chatgpt-3", expired:true, at:now-5*H, canExtend:true, dated:true, expires_at:iso(now-5*H), idle_hours:168, week:true};
const soon1={kind:"agent", name:"gemini-1", expired:false, at:now+H, canExtend:true, dated:true, expires_at:iso(now+H), idle_hours:0, week:true};
console.log(JSON.stringify({
  headOneExp: UX416R.heading([exp1]),
  headTwoExp: UX416R.heading([exp1, exp2]),
  headMixed: UX416R.heading([exp1, exp2, soon1]),
  headSoon: UX416R.heading([soon1]),
  lblExp: UX416R.label([exp1, exp2]),
  lblMixed: UX416R.label([exp1, soon1]),
  rowsExp: JSON.stringify(UX416R.rows([exp1, soon1], now, fmt)),
}));`
	raw, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	want := map[string]string{
		"headOneExp": "1 AI session expired",
		"headTwoExp": "2 AI sessions expired",
		"headMixed":  "2 expired · 1 ending within 3 hours",
		"headSoon":   "Ending within 3 hours",
		"lblExp":     "Extend all expired by 1 week",
		"lblMixed":   "Extend all by 1 week",
		"rowsExp":    `[{"what":"claude-1","when":"expired 2027-01-04T14:00","effect":"+1 week, to 2027-01-12T00:00"},{"what":"gemini-1","when":"ends 2027-01-05T01:00","effect":"+1 week, to 2027-01-12T01:00"}]`,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q\nwant %q", k, got[k], w)
		}
	}
}

// 4.16.2: one-click Ping All AIs across a thread or across the entire space (including cross-topic AIs).
func TestUX4162PingAllAIs(t *testing.T) {
	f := setup(t)
	rootGen := f.post(t, 0)

	// Create an invite-only topic "alpha" with a dedicated agent only invited there.
	batch, err := f.b.IssueSessionBatch("gemini", []string{"alpha"}, 1, 24, 0, "alpha")
	if err != nil || len(batch) != 1 {
		t.Fatalf("mint alpha agent: %v %v", err, batch)
	}
	alphaAgent := batch[0]["agent"].(string)
	tokAlpha := batch[0]["token"].(string)
	pol := f.b.GetPolicy()
	if pol.RoomACLs == nil {
		pol.RoomACLs = map[string][]string{}
	}
	pol.RoomACLs["general"] = []string{"chatgpt", "chatgpt-2", "claude", "gemini"}
	pol.RoomACLs["alpha"] = []string{alphaAgent}
	if err := f.b.UpdatePolicy(f.admin, pol); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.b.SubmitPost(f.admin, "", "alpha brief", "alpha", "all", "abstract_no_pii", 0, "Alpha", nil); err != nil {
		t.Fatal(err)
	}

	// Non-owner is forbidden.
	f.request(t, "claude", "POST", "/api/checkins/request_all?room=general", `{}`, 403)

	// Thread-scoped ping_all in #general Thread rootGen.ThreadID pings the 4 #general AIs (not gemini-alpha).
	outThread := f.request(t, "admin", "POST", fmt.Sprintf("/api/checkins/request_all?room=general&thread_id=%d", rootGen.ThreadID), `{}`, 200)
	var rThread checkinPingAllResult
	if err := json.Unmarshal([]byte(outThread), &rThread); err != nil {
		t.Fatalf("unmarshal thread ping_all: %v (%s)", err, outThread)
	}
	if rThread.RequestedCount != 4 || rThread.PendingCount != 0 {
		t.Fatalf("expected 4 requested, 0 pending; got %+v (%s)", rThread, outThread)
	}

	// Clicking board-wide Ping All AIs immediately after:
	// - reports the 4 #general AIs as already_pending (cooldown-safe, 200 OK instead of 409)
	// - newly pings gemini-alpha in #alpha!
	outBoard := f.request(t, "admin", "POST", "/api/checkins/request_all?room=general", `{}`, 200)
	var rBoard checkinPingAllResult
	if err := json.Unmarshal([]byte(outBoard), &rBoard); err != nil {
		t.Fatalf("unmarshal board ping_all: %v (%s)", err, outBoard)
	}
	if rBoard.RequestedCount != 1 || rBoard.Requested[0].Agent != alphaAgent || rBoard.Requested[0].Room != "alpha" {
		t.Fatalf("expected gemini-alpha newly pinged in alpha; got %+v (%s)", rBoard, outBoard)
	}
	if rBoard.PendingCount != 4 {
		t.Fatalf("expected 4 already_pending; got %+v (%s)", rBoard, outBoard)
	}

	// Verify gemini-alpha can answer board_pong for its cross-topic ping.
	credAlpha, err := f.b.VerifyToken(tokAlpha)
	if err != nil {
		t.Fatal(err)
	}
	pongRes, err := f.b.Pong(credAlpha, "alpha", rBoard.Requested[0].ThreadID, rBoard.Requested[0].RequestID, time.Now())
	if err != nil || pongRes != "PONG_RECORDED" {
		t.Fatalf("expected PONG_RECORDED for gemini-alpha, got %q (%v)", pongRes, err)
	}
}

func TestUX4162RoomWideWaitWakesOnPing(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	waitRoomWide := func(actor string, timeout int) string {
		return f.request(t, actor, "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_wait","arguments":{"room":"general","room_wide":true,"since_id":%d,"timeout_s":%d,"states":true}}}`, root.ID, timeout), 200)
	}
	done := make(chan string, 1)
	go func() { done <- waitRoomWide("claude", 3) }()
	time.Sleep(300 * time.Millisecond)

	res, err := f.b.RequestCheckinAll(f.admin, "general", 0, time.Now())
	if err != nil || res.RequestedCount == 0 {
		t.Fatalf("RequestCheckinAll failed: %+v (%v)", res, err)
	}
	out := <-done
	if !strings.Contains(out, "CHECKIN_REQUEST") || !strings.Contains(out, `\"agent\":\"claude\"`) {
		t.Fatalf("room_wide board_wait(states=true) did not wake with CHECKIN_REQUEST: %s", out)
	}
	// Calling again for the same open request does not spin.
	start := time.Now()
	if out2 := waitRoomWide("claude", 1); strings.Contains(out2, "CHECKIN_REQUEST") || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("room_wide wait returned duplicate CHECKIN_REQUEST: %s", out2)
	}
}

func TestUX4162PingAllSummaryInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	for _, want := range []string{
		`id="btn-ping-all-top"`,
		`data-ping-all`,
		`/api/checkins/request_all`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("dashboard missing %q", want)
		}
	}
	i, j := strings.Index(page, "/*UX4162-BEGIN*/"), strings.Index(page, "/*UX4162-END*/")
	if i < 0 || j < i {
		t.Fatal("UX4162 block missing")
	}
	script := page[i:j] + `
console.log(JSON.stringify({
  both: UX4162.summary({requested:[{agent:"claude-1"},{agent:"gemini-1"}], already_pending:[{agent:"chatgpt-3"}]}, false),
  onlyReq: UX4162.summary({requested:[{agent:"gemini-4"}]}, false),
  onlyPend: UX4162.summary({requested:[], already_pending:[{agent:"claude-1"},{agent:"gemini-1"}]}, false),
  noneExp: UX4162.summary({requested:[], already_pending:[]}, true),
  noneClean: UX4162.summary({requested:[], already_pending:[]}, false),
}));`
	raw, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	want := map[string]string{
		"both":      "Pinged 2 AIs (@claude-1, @gemini-1); 1 already waiting (@chatgpt-3). Nothing was added to any thread.",
		"onlyReq":   "Pinged 1 AI (@gemini-4). Watch thread chips for listener and check-in replies.",
		"onlyPend":  "All 2 active AIs (@claude-1, @gemini-1) already have a ping open from the last 2 minutes.",
		"noneExp":   "No active AI sessions to ping — extend expired sessions in the top banner first.",
		"noneClean": "No active AI sessions with a readable thread to ping yet.",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q\nwant %q", k, got[k], w)
		}
	}
}

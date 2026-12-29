package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type inviteFixture struct {
	*fixture
	cred *AgentCredential
}

func setupInvite(t *testing.T) *inviteFixture {
	f := setup(t)
	c, err := f.b.VerifyToken(f.keys["claude"])
	if err != nil {
		t.Fatal(err)
	}
	return &inviteFixture{f, c}
}

func (f *inviteFixture) link(t *testing.T) string {
	t.Helper()
	l, _, _, err := f.b.MakeInvite(f.admin, f.cred.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (f *inviteFixture) call(method, url string, head map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, nil)
	for k, v := range head {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func (f *inviteFixture) claim(link string) (int, string) {
	w := f.call("POST", link+"/claim", map[string]string{"X-Switchboard-Claim": "1"})
	var v struct{ Pass string }
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v.Pass
}

// status is what the board answers to a pass, without using it up as a test helper would.
func (f *inviteFixture) status(pass string) int {
	return f.call("GET", "https://example.org/b/"+f.b.boardID+"/api/messages?room=general", map[string]string{"Authorization": "Bearer " + pass}).Code
}

func TestInviteReplacesThePassOnFirstUse(t *testing.T) {
	f := setupInvite(t)
	sibling, siblingPass, err := f.b.IssueToken("claude", "agent")
	if err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "https://example.org/b/"+f.b.boardID+"/api/agents", map[string]string{"Authorization": "Bearer " + f.keys["chatgpt"]})
	if w.Code != 403 {
		t.Fatalf("an agent could reach invite making: %d", w.Code)
	}
	body := f.request(t, "admin", "POST", "/api/agents", `{"id":"`+f.cred.ID+`","action":"invite_link"}`, 200)
	var made struct {
		Link  string
		Other int `json:"other_sessions"`
	}
	if json.Unmarshal([]byte(body), &made); made.Other != 1 || !strings.HasPrefix(made.Link, "https://example.org/b/"+f.b.boardID+"/join/j_") {
		t.Fatalf("made %+v", made)
	}
	for _, m := range []string{"GET", "HEAD", "GET"} {
		w := f.call(m, made.Link, nil)
		if w.Code != 200 || strings.Contains(w.Body.String(), "claude-") || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s preview: %d %v", m, w.Code, w.Header())
		}
	}
	if fake := f.call("GET", made.Link[:len(made.Link)-3]+"xyz", nil); fake.Body.String() != f.call("GET", made.Link, nil).Body.String() {
		t.Fatal("a preview tells real links from invented ones")
	}
	if c := f.call("POST", made.Link+"/claim", nil).Code; c != 403 {
		t.Fatalf("claim without the header: %d", c)
	}
	if c := f.call("POST", made.Link+"/claim", map[string]string{"X-Switchboard-Claim": "1", "Origin": "https://evil.example"}).Code; c != 403 {
		t.Fatalf("claim from a web page: %d", c)
	}
	code, pass := f.claim(made.Link)
	if code != 200 || pass == "" {
		t.Fatalf("claim: %d", code)
	}
	if c, _ := f.claim(made.Link); c != 410 {
		t.Fatalf("second claim: %d", c)
	}
	if f.status(f.keys["claude"]) != 200 || f.status(siblingPass) != 200 {
		t.Fatal("the present passes ended before the new one was used")
	}
	if c := f.status(pass); c != 200 {
		t.Fatalf("new pass: %d", c)
	}
	// More tries than the ten that block an address.
	for i := 0; i < 12; i++ {
		if a, b := f.status(f.keys["claude"]), f.status(siblingPass); a != 401 || b != 401 {
			t.Fatalf("try %d: old pass %d, sibling %d", i, a, b)
		}
		f.claim(made.Link)
	}
	if c := f.status(pass); c != 200 {
		t.Fatalf("an old session's retries blocked the new one: %d", c)
	}
	if n, _ := f.b.extendExpiredAgents(f.admin, 24); len(n) != 0 {
		t.Fatalf("Extend all revived %v (sibling %s)", n, sibling.ID)
	}
	got, err := f.b.VerifyToken(pass)
	if err != nil || got.ID != f.cred.ID || got.ExpiresAt != f.cred.ExpiresAt {
		t.Fatalf("identity changed: %+v %v", got, err)
	}
	f.b.flushActivity()
	ticket := made.Link[strings.LastIndex(made.Link, "/")+1:]
	_ = filepath.Walk(filepath.Dir(f.b.agentsPath), func(p string, i os.FileInfo, _ error) error {
		if raw, e := os.ReadFile(p); e == nil && (strings.Contains(string(raw), ticket) || strings.Contains(string(raw), pass)) {
			t.Errorf("%s holds the link or the pass", p)
		}
		return nil
	})
}

func TestInviteHasOneWinner(t *testing.T) {
	f := setupInvite(t)
	link := f.link(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := map[string]bool{}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, p := f.claim(link); c == 200 {
				mu.Lock()
				wins[p] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(wins) != 1 {
		t.Fatalf("%d winners", len(wins))
	}
	for p := range wins { // many first uses at once must all succeed
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if c := f.status(p); c != 200 {
					t.Errorf("first use: %d", c)
				}
			}()
		}
	}
	wg.Wait()
}

func TestInviteStopsWhenThingsChange(t *testing.T) {
	change := func(action string) func(*testing.T, *inviteFixture) {
		return func(t *testing.T, f *inviteFixture) {
			if _, err := f.b.manageAgent(f.admin, agentChange{ID: f.cred.ID, Action: action}); err != nil {
				t.Fatal(err)
			}
		}
	}
	later := func(_ *testing.T, f *inviteFixture) {
		at := time.Now().Add(inviteTTL + time.Second)
		f.b.invites.mu.Lock()
		f.b.invites.now = func() time.Time { return at }
		f.b.invites.mu.Unlock()
	}
	remake := func(t *testing.T, f *inviteFixture) { f.link(t) }
	for name, c := range map[string]struct {
		do       func(*testing.T, *inviteFixture)
		oldWorks bool
	}{
		"paused": {change("freeze"), false}, "revoked": {change("revoke"), false}, "deleted": {change("delete"), false},
		"rotated": {change("rotate"), false}, "ended": {change("expire"), false},
		"too late": {later, true}, "newer link": {remake, true},
	} {
		t.Run(name+" before the claim", func(t *testing.T) {
			f := setupInvite(t)
			link := f.link(t)
			c.do(t, f)
			if code, _ := f.claim(link); code != 410 {
				t.Fatalf("claim: %d", code)
			}
			if ok := f.status(f.keys["claude"]) == 200; ok != c.oldWorks {
				t.Fatalf("old pass works: %v", ok)
			}
		})
		t.Run(name+" before the first use", func(t *testing.T) {
			f := setupInvite(t)
			code, pass := f.claim(f.link(t))
			if code != 200 {
				t.Fatal(code)
			}
			c.do(t, f)
			if code := f.status(pass); code != 401 {
				t.Fatalf("new pass: %d", code)
			}
			if ok := f.status(f.keys["claude"]) == 200; ok != c.oldWorks {
				t.Fatalf("old pass works: %v", ok)
			}
		})
	}
}

func TestInviteForAnExpiredPassNeedsConsent(t *testing.T) {
	f := setupInvite(t)
	if _, err := f.b.manageAgent(f.admin, agentChange{ID: f.cred.ID, Action: "expire"}); err != nil {
		t.Fatal(err)
	}
	f.request(t, "admin", "POST", "/api/agents", `{"id":"`+f.cred.ID+`","action":"invite_link"}`, 400)
	link, _, _, err := f.b.MakeInvite(f.admin, f.cred.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	_, pass := f.claim(link)
	c, err := f.b.VerifyToken(pass)
	if err != nil {
		t.Fatal(err)
	}
	if end, _ := time.Parse(time.RFC3339, c.ExpiresAt); time.Until(end) < 6*24*time.Hour || time.Until(end) > 8*24*time.Hour {
		t.Fatalf("ends %s", c.ExpiresAt)
	}
}

// appBridge is one app connected through the joining connector, with everything it was ever sent.
type appBridge struct {
	t    *testing.T
	in   *io.PipeWriter
	mu   sync.Mutex
	seen strings.Builder
	got  chan string
	n    int
}

func (f *inviteFixture) app(t *testing.T, board, dir string) *appBridge {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	a := &appBridge{t: t, in: inW, got: make(chan string, 64)}
	go func() { _ = outW.CloseWithError(runJoiningMCPBridge(inR, outW, board, "", dir)) }()
	go func() {
		d := json.NewDecoder(outR)
		for {
			var m json.RawMessage
			if d.Decode(&m) != nil {
				close(a.got)
				return
			}
			a.mu.Lock()
			a.seen.Write(m)
			a.mu.Unlock()
			a.got <- string(m)
		}
	}()
	t.Cleanup(func() { _ = inW.Close(); _ = outR.Close() })
	return a
}

func (a *appBridge) send(method, params string) string {
	a.n++
	id := fmt.Sprintf(`"q%d"`, a.n)
	_, _ = io.WriteString(a.in, `{"jsonrpc":"2.0","id":`+id+`,"method":"`+method+`","params":`+params+"}\n")
	return id
}

func (a *appBridge) want(id string) string {
	a.t.Helper()
	for {
		select {
		case m, ok := <-a.got:
			if !ok {
				a.t.Fatal("the connector stopped")
			}
			if strings.Contains(m, `"id":`+id) {
				return m
			}
		case <-time.After(10 * time.Second):
			a.t.Fatalf("no answer to %s", id)
		}
	}
}

func (a *appBridge) tool(name, args string) string {
	a.t.Helper()
	return a.want(a.send("tools/call", `{"name":"`+name+`","arguments":`+args+`}`))
}

func TestAppJoinsWithOnlyALink(t *testing.T) {
	f := setupInvite(t)
	f.post(t, 0)
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	local := func(credID string) string {
		l, _, _, err := f.b.MakeInvite(f.admin, credID, false)
		if err != nil {
			t.Fatal(err)
		}
		return srv.URL + l[strings.Index(l, "/b/"):]
	}
	dir := filepath.Join(t.TempDir(), "conf")
	a := f.app(t, "", dir)
	if m := a.want(a.send("initialize", `{"protocolVersion":"2025-06-18"}`)); !strings.Contains(m, `"2025-06-18"`) || !strings.Contains(m, "invite link") {
		t.Fatal(m)
	}
	if m := a.want(a.send("tools/list", `{}`)); !strings.Contains(m, "board_join") || strings.Contains(m, "board_post") {
		t.Fatal(m)
	}
	if m := a.tool("board_rooms", `{}`); !strings.Contains(m, "not connected") || !strings.Contains(m, `"isError":true`) {
		t.Fatal(m)
	}
	for _, bad := range []string{"", "http://example.org/b/b1/join/j_aaaaaaaaaaaaaaaaaaaaaaaaaaaa", srv.URL + "/b/" + f.b.boardID, "https://u:p@example.org/join/j_aaaaaaaaaaaaaaaaaaaaaaaaaaaa", srv.URL + "/join/j_aaaaaaaaaaaaaaaaaaaaaaaaaaaa?x=1"} {
		if m := a.tool("board_join", `{"link":"`+bad+`"}`); !strings.Contains(m, `"isError":true`) {
			t.Fatalf("accepted %q: %s", bad, m)
		}
	}
	link := local(f.cred.ID)
	if m := a.tool("board_join", `{"link":"`+link+`"}`); !strings.Contains(m, "as claude") || !strings.Contains(m, `"isError":false`) {
		t.Fatal(m)
	}
	if m := a.want(a.send("tools/list", `{}`)); !strings.Contains(m, "board_join") || !strings.Contains(m, "board_post") {
		t.Fatal(m)
	}
	if m := a.tool("board_post", `{"room":"general","thread_topic":"From the app","content":"ordinary test message","privacy_attestation":"abstract_no_pii"}`); !strings.Contains(m, "as claude") {
		t.Fatal(m)
	}
	if m := a.tool("board_join", `{"link":"`+link+`"}`); !strings.Contains(m, `"isError":true`) {
		t.Fatal("a used link worked again")
	}

	// A second app started later has the saved access.
	if m := f.app(t, "", dir).tool("board_rooms", `{}`); !strings.Contains(m, "general") {
		t.Fatal(m)
	}

	// Become chatgpt while a wait as claude is open. Claude's private thread must be out of reach.
	secret := f.post(t, 0)
	if _, err := f.b.SetThreadACL(f.admin, secret.ThreadID, []string{"claude"}); err != nil {
		t.Fatal(err)
	}
	read := fmt.Sprintf(`{"room":"general","thread_id":%d}`, secret.ThreadID)
	if m := a.tool("board_read", read); !strings.Contains(m, "ordinary test message") {
		t.Fatal("claude cannot read its own thread: " + m)
	}
	wait := a.send("tools/call", fmt.Sprintf(`{"name":"board_wait","arguments":{"room":"general","since_id":%d,"room_wide":true,"timeout_seconds":30}}`, secret.ID))
	time.Sleep(200 * time.Millisecond)
	join := a.send("tools/call", `{"name":"board_join","arguments":{"link":"`+local(f.agent.ID)+`"}}`)
	var joined, waited string
	for joined == "" || waited == "" {
		select {
		case m := <-a.got:
			if strings.Contains(m, `"id":`+join) {
				joined = m
			} else if strings.Contains(m, `"id":`+wait) {
				waited = m
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("joined %q, waited %q", joined, waited)
		}
	}
	if !strings.Contains(joined, "as chatgpt") || !strings.Contains(joined, "no longer claude") || !strings.Contains(waited, "another agent") {
		t.Fatalf("%s\n%s", joined, waited)
	}
	if m := a.tool("board_read", read); strings.Contains(m, "ordinary test message") {
		t.Fatal("chatgpt reads claude's thread: " + m)
	}

	a.mu.Lock()
	seen := a.seen.String()
	a.mu.Unlock()
	if strings.Contains(seen, "ab_"+f.b.boardID) || !strings.Contains(seen, "tools/list_changed") {
		t.Fatal("the app saw a pass, or no tool update")
	}
	if i, err := os.Stat(filepath.Join(dir, "default.json")); err != nil || i.Mode().Perm() != 0o600 {
		t.Fatalf("saved pass: %v %v", i, err)
	}
	if i, err := os.Stat(dir); err != nil || i.Mode().Perm() != 0o700 {
		t.Fatalf("folder: %v %v", i, err)
	}
}

// Text on a board must not be able to move a session to someone else's server.
func TestJoinStaysOnItsBoard(t *testing.T) {
	f := setupInvite(t)
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer other.Close()
	a := f.app(t, srv.URL+"/b/"+f.b.boardID, filepath.Join(t.TempDir(), "c"))
	m := a.tool("board_join", `{"link":"`+other.URL+`/b/b0000000000/join/j_aaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	if !strings.Contains(m, "tied to another board") || hits != 0 {
		t.Fatalf("%d requests, %s", hits, m)
	}
}

// If the new pass is refused, the session stays what it was, on disk too.
func TestRefusedJoinKeepsTheOldAccess(t *testing.T) {
	f := setupInvite(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.h.ServeHTTP(w, r)
		if strings.HasSuffix(r.URL.Path, "/claim") {
			_, _ = f.b.manageAgent(f.admin, agentChange{ID: f.agent.ID, Action: "freeze"})
		}
	}))
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "c")
	a := f.app(t, "", dir)
	join := func(id string) string {
		l, _, _, err := f.b.MakeInvite(f.admin, id, false)
		if err != nil {
			t.Fatal(err)
		}
		return a.tool("board_join", `{"link":"`+srv.URL+l[strings.Index(l, "/b/"):]+`"}`)
	}
	if m := join(f.cred.ID); !strings.Contains(m, "as claude") {
		t.Fatal(m)
	}
	if _, err := f.b.manageAgent(f.admin, agentChange{ID: f.agent.ID, Action: "unfreeze"}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "default.json"))
	if m := join(f.agent.ID); !strings.Contains(m, "nothing changed here") {
		t.Fatal(m)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "default.json"))
	if string(before) != string(after) || !strings.Contains(a.tool("board_rooms", `{}`), "general") {
		t.Fatal("the earlier access was lost")
	}
}

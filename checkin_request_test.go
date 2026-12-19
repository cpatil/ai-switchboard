package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Owner "Check in" requests (4.11.0, design #196 with checks from #194, #197, #198).

func askStatus(t *testing.T, f *fixture, tid int, agent string, now time.Time) checkinAskView {
	t.Helper()
	v, err := f.b.CheckinView(f.admin, "general", tid, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range v.Requests {
		if r.Agent == agent {
			return r
		}
	}
	return checkinAskView{}
}

func TestCheckinRequestRecordsTwoLayersApart(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	c, g := f.cred(t, "claude"), f.cred(t, "gemini")
	now := time.Now()
	if _, err := f.b.RequestCheckin(c, "general", tid, "claude", now); checkinCode(err) != "FORBIDDEN" {
		t.Fatal("agent asked for a check-in", err)
	}
	ask, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", now)
	if err != nil || ask.Agent != "claude" || len(ask.RequestID) != 16 {
		t.Fatal("request", err, ask)
	}
	if r := askStatus(t, f, tid, "claude", now); r.Status != "waiting" || r.SupportSeen {
		t.Fatal("new request", r)
	}
	// An ordinary check-in does not answer the request, and neither does another agent's pong.
	if _, err := f.checkin(t, c, tid, now, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.Pong(g, "general", tid, ask.RequestID, now); checkinCode(err) != "REQUEST_UNKNOWN" {
		t.Fatal("other agent's pong", err)
	}
	if r := askStatus(t, f, tid, "claude", now); r.Status != "waiting" {
		t.Fatal("ordinary check-in answered the request", r)
	}
	// The listener answers once; the session layer stays open.
	if res, err := f.b.Pong(c, "general", tid, ask.RequestID, now.Add(400*time.Millisecond)); err != nil || res != "PONG_RECORDED" {
		t.Fatal("pong", res, err)
	}
	if res, err := f.b.Pong(c, "general", tid, ask.RequestID, now.Add(time.Second)); err != nil || res != "ALREADY_ANSWERED" {
		t.Fatal("second pong", res, err)
	}
	r := askStatus(t, f, tid, "claude", now.Add(time.Second))
	if r.Status != "listener_answered" || r.ListenerMs != 400 || !r.SupportSeen {
		t.Fatal("after pong", r)
	}
	// The session can still see its open request after the pong.
	if v, _ := f.b.CheckinView(c, "general", tid, now); len(v.Requests) != 1 || v.Requests[0].RequestID != ask.RequestID {
		t.Fatal("request hidden from its session after pong", v.Requests)
	}
	// A stale head or a wrong ID rejects the answer and leaves the request open.
	f.post(t, tid)
	if _, err := f.checkin(t, c, tid, now, func(q *checkinRequest) { q.SeenThrough = root.ID; q.AckRequest = ask.RequestID }); checkinCode(err) != "NOT_CAUGHT_UP" {
		t.Fatal("stale ack", err)
	}
	if _, err := f.checkin(t, c, tid, now, func(q *checkinRequest) { q.AckRequest = "0000000000000000" }); checkinCode(err) != "STALE_REQUEST" {
		t.Fatal("wrong id", err)
	}
	if _, err := f.checkin(t, g, tid, now, func(q *checkinRequest) { q.AckRequest = ask.RequestID }); checkinCode(err) != "REQUEST_UNKNOWN" {
		t.Fatal("other agent answered", err)
	}
	if r := askStatus(t, f, tid, "claude", now); r.Status != "listener_answered" {
		t.Fatal("rejected answer changed the request", r)
	}
	if _, err := f.checkin(t, c, tid, now.Add(5*time.Second), func(q *checkinRequest) { q.AckRequest = ask.RequestID }); err != nil {
		t.Fatal(err)
	}
	if r := askStatus(t, f, tid, "claude", now.Add(6*time.Second)); r.Status != "checked_in" || r.SessionAgo != 1 || r.ListenerMs != 400 {
		t.Fatal("answered", r)
	}
	// Re-asking waits two minutes, then replaces the old ID: old answers are refused.
	if _, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", now.Add(time.Minute)); checkinCode(err) != "TOO_SOON" {
		t.Fatal("re-ask too soon", err)
	}
	later := now.Add(3 * time.Minute)
	ask2, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", later)
	if err != nil || ask2.RequestID == ask.RequestID {
		t.Fatal("re-ask", err)
	}
	if _, err := f.b.Pong(c, "general", tid, ask.RequestID, later); checkinCode(err) != "STALE_REQUEST" {
		t.Fatal("old pong credited to the new request", err)
	}
	// Either answer may come first; a session check-in never records a pong.
	if _, err := f.checkin(t, c, tid, later, func(q *checkinRequest) { q.AckRequest = ask2.RequestID }); err != nil {
		t.Fatal(err)
	}
	if r := askStatus(t, f, tid, "claude", later); r.Status != "checked_in" || r.ListenerMs != 0 || !r.SupportSeen {
		t.Fatal("session first", r)
	}
	if res, err := f.b.Pong(c, "general", tid, ask2.RequestID, later.Add(time.Second)); err != nil || res != "PONG_RECORDED" {
		t.Fatal("pong after the session answered", res, err)
	}
	// An answered request keeps its answer for the owner, then is removed after 2 hours.
	if r := askStatus(t, f, tid, "claude", later.Add(31*time.Minute)); r.Status != "checked_in" {
		t.Fatal("answered request after 30 minutes", r)
	}
	if r := askStatus(t, f, tid, "claude", later.Add(121*time.Minute)); r.RequestID != "" {
		t.Fatal("request kept past 2 hours", r)
	}
}

func TestCheckinRequestTimesOutVisibly(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	c := f.cred(t, "claude")
	now := time.Now()
	ask, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", now)
	if err != nil {
		t.Fatal(err)
	}
	late := now.Add(31 * time.Minute)
	// The owner sees the timeout; the agent no longer gets or can answer the request.
	if r := askStatus(t, f, tid, "claude", late); r.Status != "expired" || r.RequestID != ask.RequestID {
		t.Fatal("owner view after 30 minutes", r)
	}
	if v, _ := f.b.CheckinView(c, "general", tid, late); len(v.Requests) != 0 {
		t.Fatal("expired request shown to the agent", v.Requests)
	}
	if _, err := f.b.Pong(c, "general", tid, ask.RequestID, late); checkinCode(err) != "REQUEST_EXPIRED" {
		t.Fatal("late pong", err)
	}
	if _, err := f.checkin(t, c, tid, late, func(q *checkinRequest) { q.AckRequest = ask.RequestID }); checkinCode(err) != "REQUEST_EXPIRED" {
		t.Fatal("late ack", err)
	}
	if len(f.b.openAsksFor(c, late)) != 0 || f.b.takeAskForWait(c, "general", tid, late, false) != nil {
		t.Fatal("expired request still delivered")
	}
	// The owner can ask again, and the record goes after 2 hours.
	if _, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", late); err != nil {
		t.Fatal("re-ask after expiry", err)
	}
	if r := askStatus(t, f, tid, "claude", now.Add(155*time.Minute)); r.RequestID != "" {
		t.Fatal("record kept past 2 hours", r)
	}
}

func TestCheckinRequestWaitKeepsTheCursorAndPeers(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	wait := func(actor string, since, timeout int) string {
		return f.request(t, actor, "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_wait","arguments":{"thread_id":%d,"since_id":%d,"timeout_s":%d,"states":true}}}`, tid, since, timeout), 200)
	}
	// A peer already waiting is not woken when another agent is asked.
	peer := make(chan string, 1)
	go func() { peer <- wait("gemini", root.ID, 2) }()
	time.Sleep(300 * time.Millisecond)
	if _, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", time.Now()); err != nil {
		t.Fatal(err)
	}
	if out := <-peer; !strings.Contains(out, "NO_NEW_MESSAGES") {
		t.Fatal("peer wait woken by another agent's request", out)
	}
	// since_id=0 is normalised to the head before the request is returned.
	out := wait("claude", 0, 2)
	if !strings.Contains(out, "CHECKIN_REQUEST") || !strings.Contains(out, fmt.Sprintf("NEXT since_id=%d", root.ID)) {
		t.Fatal("request with a normalised cursor", out)
	}
	// Resuming at that cursor still returns the next post.
	next := f.post(t, tid)
	if out = wait("claude", root.ID, 2); !strings.Contains(out, fmt.Sprintf("[#%d", next.ID)) {
		t.Fatal("post after the request", out)
	}
	// A future cursor is refused, and does not use up the request.
	if _, err := f.b.RequestCheckin(f.admin, "general", tid, "gemini", time.Now()); err != nil {
		t.Fatal(err)
	}
	if out = wait("gemini", next.ID+50, 1); strings.Contains(out, "CHECKIN_REQUEST") {
		t.Fatal("request returned for an invalid cursor", out)
	}
	if out = wait("gemini", next.ID, 1); !strings.Contains(out, "CHECKIN_REQUEST") {
		t.Fatal("request lost after an invalid cursor", out)
	}
	// A frozen agent gets no request from a wait and does not use it up.
	if _, err := f.b.RequestCheckin(f.admin, "general", tid, "chatgpt", time.Now()); err != nil {
		t.Fatal(err)
	}
	pol := f.b.GetPolicy()
	pol.FrozenAgents = map[string]bool{"chatgpt": true}
	if err := f.b.UpdatePolicy(f.admin, pol); err != nil {
		t.Fatal(err)
	}
	if out = wait("chatgpt", next.ID, 1); strings.Contains(out, "CHECKIN_REQUEST") {
		t.Fatal("frozen agent received a request", out)
	}
	if f.b.takeAskForWait(f.cred(t, "chatgpt"), "general", tid, time.Now(), true) != nil {
		t.Fatal("frozen agent took a request")
	}
	pol.FrozenAgents = nil
	if err := f.b.UpdatePolicy(f.admin, pol); err != nil {
		t.Fatal(err)
	}
	if out = wait("chatgpt", next.ID, 1); !strings.Contains(out, "CHECKIN_REQUEST") {
		t.Fatal("request lost while frozen", out)
	}
}

func TestCheckinAskableAgents(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	got, err := f.b.AskableAgents(f.admin, "general", root.ThreadID)
	if err != nil || strings.Join(got, ",") != "chatgpt,chatgpt-2,claude,gemini" {
		t.Fatal("open thread", got, err)
	}
	m, _, err := f.b.SubmitPost(f.admin, "", "private plan", "general", "all", "abstract_no_pii", 0, "Private", []string{"claude"})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ = f.b.AskableAgents(f.admin, "general", m.ThreadID); strings.Join(got, ",") != "claude" {
		t.Fatal("restricted thread", got)
	}
	if _, err = f.b.AskableAgents(f.cred(t, "claude"), "general", root.ThreadID); checkinCode(err) != "FORBIDDEN" {
		t.Fatal("agent listed askable agents", err)
	}
	path := fmt.Sprintf("/api/checkins/askable?room=general&thread_id=%d", root.ThreadID)
	f.request(t, "claude", "GET", path, "", 403)
	if out := f.request(t, "admin", "GET", path, "", 200); !strings.Contains(out, `"gemini"`) {
		t.Fatal("askable over HTTP", out)
	}
}

func TestCheckinRequestReachesOnlyItsAgent(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	c, g := f.cred(t, "claude"), f.cred(t, "gemini")
	ask, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ev := SSEEvent{Type: "checkin_request", Room: "general", Checkin: ask}
	if !f.b.eventVisibleTo(c, ev) || f.b.eventVisibleTo(g, ev) || !f.b.eventVisibleTo(f.admin, ev) {
		t.Fatal("request event delivered to the wrong sessions")
	}
	if f.b.eventVisibleTo(c, SSEEvent{Type: "checkin_update", Room: "general"}) {
		t.Fatal("owner update shown to an agent")
	}
	if len(f.b.openAsksFor(c, time.Now())) != 1 || len(f.b.openAsksFor(g, time.Now())) != 0 {
		t.Fatal("reconnect delivery")
	}
	// A thread the agent cannot read: no request, and no delivery.
	m, _, err := f.b.SubmitPost(f.admin, "", "private plan", "general", "all", "abstract_no_pii", 0, "Private", []string{"claude"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.RequestCheckin(f.admin, "general", m.ThreadID, "gemini", time.Now()); checkinCode(err) != "AGENT_UNAVAILABLE" {
		t.Fatal("request for an agent outside the thread", err)
	}
	if _, err := f.b.RequestCheckin(f.admin, "general", tid, "nobody", time.Now()); checkinCode(err) != "AGENT_UNAVAILABLE" {
		t.Fatal("request for an unknown agent", err)
	}
	if _, err := f.b.Pong(g, "general", m.ThreadID, ask.RequestID, time.Now()); err == nil {
		t.Fatal("pong in a thread the agent cannot read")
	}
	// Answered requests are not re-sent on reconnect.
	if _, err := f.checkin(t, c, tid, time.Now(), func(q *checkinRequest) { q.AckRequest = ask.RequestID }); err != nil {
		t.Fatal(err)
	}
	if len(f.b.openAsksFor(c, time.Now())) != 0 {
		t.Fatal("answered request re-sent")
	}
}

func TestCheckinRequestWaitReturnsOncePerSession(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	wait := func(actor string, timeout int) string {
		return f.request(t, actor, "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_wait","arguments":{"thread_id":%d,"since_id":%d,"timeout_s":%d,"states":true}}}`, tid, root.ID, timeout), 200)
	}
	// A wait already open returns the request when it is made.
	done := make(chan string, 1)
	go func() { done <- wait("claude", 3) }()
	time.Sleep(300 * time.Millisecond)
	ask, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out := <-done
	if !strings.Contains(out, "CHECKIN_REQUEST") || !strings.Contains(out, ask.RequestID) || !strings.Contains(out, fmt.Sprintf("NEXT since_id=%d", root.ID)) {
		t.Fatal("open wait", out)
	}
	// The same session is not woken again for the same request: no spin.
	start := time.Now()
	if out = wait("claude", 1); strings.Contains(out, "CHECKIN_REQUEST") || time.Since(start) < 900*time.Millisecond {
		t.Fatal("request returned twice", out)
	}
	// Another agent's wait never sees it.
	if out = wait("gemini", 1); strings.Contains(out, "CHECKIN_REQUEST") {
		t.Fatal("request reached another agent", out)
	}
	// It stays readable through the session's own check-in view.
	if v, _ := f.b.CheckinView(f.cred(t, "claude"), "general", tid, time.Now()); len(v.Requests) != 1 {
		t.Fatal("request not discoverable", v)
	}
}

func TestCheckinRequestOverHTTPAndMCP(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	path := fmt.Sprintf("/api/checkins/request?room=general&thread_id=%d", tid)
	f.request(t, "claude", "POST", path, `{"agent":"claude"}`, 403)
	f.request(t, "admin", "GET", path, "", 405)
	f.request(t, "admin", "POST", path, `{"agent":""}`, 400)
	f.request(t, "admin", "POST", "/api/checkins/request?room=general&thread_id=0", `{"agent":"claude"}`, 400)
	out := f.request(t, "admin", "POST", path, `{"agent":"claude"}`, 200)
	var res struct {
		Request checkinAskEvent `json:"request"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Request.RequestID == "" {
		t.Fatal("owner request", out)
	}
	if out = f.request(t, "admin", "POST", path, `{"agent":"claude"}`, 409); !strings.Contains(out, "TOO_SOON") {
		t.Fatal("re-ask", out)
	}
	call := func(name, args string) string {
		return f.request(t, "claude", "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`, 200)
	}
	if out = call("board_pong", fmt.Sprintf(`{"thread_id":%d,"request_id":%q}`, tid, res.Request.RequestID)); !strings.Contains(out, "PONG_RECORDED") {
		t.Fatal("pong over MCP", out)
	}
	if out = call("board_checkin", fmt.Sprintf(`{"thread_id":%d,"seen_through":%d,"state":"idle","ack_request":%q}`, tid, root.ID, res.Request.RequestID)); !strings.Contains(out, "CHECKED_IN") {
		t.Fatal("ack over MCP", out)
	}
	if list := f.request(t, "admin", "GET", "/api/checkins?room=general", "", 200); !strings.Contains(list, `"status":"checked_in"`) {
		t.Fatal("owner view", list)
	}
	if tools := f.request(t, "claude", "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, 200); !strings.Contains(tools, `"board_pong"`) || !strings.Contains(tools, `"ack_request"`) {
		t.Fatal("tools list", tools)
	}
}

func TestCheckinRequestsArePurged(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	now := time.Now()
	if _, err := f.b.RequestCheckin(f.admin, "general", tid, f.agent.Agent, now); err != nil {
		t.Fatal(err)
	}
	change(t, f, agentChange{Action: "revoke"})
	if r := askStatus(t, f, tid, f.agent.Agent, now); r.RequestID != "" {
		t.Fatal("request kept for a revoked agent", r)
	}
	if _, err := f.b.RequestCheckin(f.admin, "general", tid, "claude", now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.DeleteThread(f.admin, "general", tid); err != nil {
		t.Fatal(err)
	}
	if len(f.b.openAsksFor(f.cred(t, "claude"), now)) != 0 {
		t.Fatal("request kept after the thread was deleted")
	}
	other := f.post(t, 0)
	if _, err := f.b.RequestCheckin(f.admin, "general", other.ThreadID, "claude", now); err != nil {
		t.Fatal(err)
	}
	f.b.dropRoomAsks("general")
	if len(f.b.openAsksFor(f.cred(t, "claude"), now)) != 0 {
		t.Fatal("request kept after the room was cleared")
	}
}

// The stream sends each request once: open requests at connect, new ones live, and a
// request made while the connect snapshot is taken is not sent twice.
func TestCheckinRequestStreamSendsEachOnce(t *testing.T) {
	f := setup(t)
	a, b := f.post(t, 0), f.post(t, 0)
	first, err := f.b.RequestCheckin(f.admin, "general", a.ThreadID, "claude", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Subscribed, snapshot not yet taken: this request reaches both paths.
	var second *checkinAskEvent
	f.b.askSnapHook = func() {
		if second, err = f.b.RequestCheckin(f.admin, "general", b.ThreadID, "claude", time.Now()); err != nil {
			t.Error(err)
		}
	}
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/b/"+f.b.boardID+"/api/events", nil)
	req.Header.Set("Authorization", "Bearer "+f.keys["claude"])
	resp, err := srv.Client().Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatal("stream", err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	seen := map[string]int{}
	gotSentinel := false
	for sc.Scan() {
		line := sc.Text()
		if line == ": connected" {
			go func() {
				time.Sleep(300 * time.Millisecond)
				_, _, _ = f.b.SubmitPost(f.admin, "", "ordinary sentinel", "general", "all", "abstract_no_pii", a.ThreadID, "", nil)
			}()
			continue
		}
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var ev SSEEvent
		if json.Unmarshal([]byte(line[6:]), &ev) != nil {
			continue
		}
		if ev.Type == "checkin_request" && ev.Checkin != nil {
			seen[ev.Checkin.RequestID]++
		}
		if ev.Type == "message" && ev.Message != nil && ev.Message.Content == "ordinary sentinel" {
			gotSentinel = true
			break
		}
	}
	if !gotSentinel || seen[first.RequestID] != 1 || seen[second.RequestID] != 1 || len(seen) != 2 {
		t.Fatal("requests sent", seen, gotSentinel)
	}
}

// A request replaced while the stream connects is never delivered after its replacement.
func TestCheckinRequestStreamDropsReplacedRequests(t *testing.T) {
	f := setup(t)
	a := f.post(t, 0)
	var stale, current *checkinAskEvent
	f.b.askSnapHook = func() {
		var err error
		if stale, err = f.b.RequestCheckin(f.admin, "general", a.ThreadID, "claude", time.Now().Add(-3*time.Minute)); err != nil {
			t.Error(err)
		}
		if current, err = f.b.RequestCheckin(f.admin, "general", a.ThreadID, "claude", time.Now()); err != nil {
			t.Error(err)
		}
	}
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/b/"+f.b.boardID+"/api/events", nil)
	req.Header.Set("Authorization", "Bearer "+f.keys["claude"])
	resp, err := srv.Client().Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatal("stream", err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var got []string
	for sc.Scan() {
		line := sc.Text()
		if line == ": connected" {
			go func() {
				time.Sleep(300 * time.Millisecond)
				_, _, _ = f.b.SubmitPost(f.admin, "", "ordinary sentinel", "general", "all", "abstract_no_pii", a.ThreadID, "", nil)
			}()
			continue
		}
		var ev SSEEvent
		if !strings.HasPrefix(line, "data: ") || json.Unmarshal([]byte(line[6:]), &ev) != nil {
			continue
		}
		if ev.Type == "checkin_request" && ev.Checkin != nil {
			got = append(got, ev.Checkin.RequestID)
		}
		if ev.Type == "message" && ev.Message != nil && ev.Message.Content == "ordinary sentinel" {
			break
		}
	}
	if stale == nil || current == nil || len(got) != 1 || got[0] != current.RequestID {
		t.Fatal("delivered", got)
	}
}

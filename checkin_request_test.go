package main

import (
	"encoding/json"
	"fmt"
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
	// Requests expire after 30 minutes.
	if r := askStatus(t, f, tid, "claude", later.Add(31*time.Minute)); r.RequestID != "" {
		t.Fatal("expired request still shown", r)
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

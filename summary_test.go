package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func (f *fixture) requestSummary(t *testing.T, tid int) Message {
	t.Helper()
	path := "/api/threads/summary?room=general&thread_id=" + strconv.Itoa(tid)
	list := f.request(t, "admin", "GET", path, "", 200)
	if !strings.Contains(list, f.agent.ID) {
		t.Fatal("writer missing")
	}
	out := f.request(t, "admin", "POST", path, fmt.Sprintf(`{"session_id":%q}`, f.agent.ID), 201)
	var res struct{ Message Message }
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Message.Summary == nil || res.Message.ID != res.Message.Summary.RequestID || res.Message.Summary.Expires <= time.Now().Unix() {
		t.Fatal("invalid request", err)
	}
	return res.Message
}

func (f *fixture) sendSummary(t *testing.T, r Message, content string) (*Message, *QuarantinedPost, error) {
	t.Helper()
	return f.b.submitPost(f.agent, "", content, r.Room, "all", "abstract_no_pii", r.ThreadID, "", nil, postOptions{summary: &summaryPost{RequestID: r.ID}})
}

func (f *fixture) contextPage(t *testing.T, tid int) (summaryView, []Message) {
	t.Helper()
	pins := map[int]summaryView{}
	msgs, _, err := f.b.readWithPins(f.agent, "general", tid, 10, 0, 0, pins, true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return pins[tid], msgs
}

func TestSummaryContext(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	if pin, msgs := f.contextPage(t, tid); pin.ID != 0 || len(msgs) != 1 {
		t.Fatal("fallback")
	}
	r := f.requestSummary(t, tid)
	if r.Summary.ThroughID != root.ID || r.Recipient != f.agent.Agent {
		t.Fatal("wrong cutoff or writer")
	}
	during := f.post(t, tid)
	second := f.post(t, tid)
	body := fmt.Sprintf(`{"thread_id":%d,"summary_request_id":%d,"content":"Decision in #1"}`, tid, r.ID)
	f.request(t, "chatgpt", "POST", "/api/messages", body, 201)
	pin, msgs := f.contextPage(t, tid)
	if !pin.Stale || pin.ThroughID != root.ID || pin.Content != "Decision in #1" || pin.Sender != f.agent.Agent || !hasSummaryPageID(msgs, during.ID) {
		t.Fatal("missed concurrent reply")
	}
	if _, _, e := f.sendSummary(t, r, "duplicate"); e == nil {
		t.Fatal("duplicate accepted")
	}
	arg := fmt.Sprintf(`{"thread_id":%d,"limit":1}`, tid)
	call := func(name, args string) string {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args)
		return f.request(t, "chatgpt", "POST", "/mcp", req, 200)
	}
	ctx := call("board_context", arg)
	if !strings.Contains(ctx, "Decision in #1") || !strings.Contains(ctx, fmt.Sprintf("NEXT since_id=%d", during.ID)) {
		t.Fatal("bad first page")
	}
	more := call("board_read", fmt.Sprintf(`{"thread_id":%d,"since_id":%d,"limit":1}`, tid, during.ID))
	if !strings.Contains(more, fmt.Sprintf("[#%d |", second.ID)) {
		t.Fatal("skipped update")
	}
	req := f.requestSummary(t, tid)
	result := call("board_post", fmt.Sprintf(`{"thread_id":%d,"summary_request_id":%d,"content":"Second decision"}`, tid, req.ID))
	if !strings.Contains(result, "Posted verified") {
		t.Fatal("MCP summary failed")
	}
	if pin, _ := f.contextPage(t, tid); pin.Stale || pin.ThroughID != second.ID || pin.Content != "Second decision" {
		t.Fatal("refresh failed")
	}
	page := f.request(t, "admin", "GET", "/api/messages?pins=1&limit=1&before_id=2", "", 200)
	if !strings.Contains(page, "Second decision") {
		t.Fatal("missing pin on older page")
	}
	if _, err := f.b.DeleteThread(f.admin, "general", tid); err != nil {
		t.Fatal(err)
	}
	f.request(t, "chatgpt", "GET", "/api/messages?context=1&thread_id="+strconv.Itoa(tid), "", 404)
	if strings.Contains(f.request(t, "admin", "GET", "/api/messages?pins=1", "", 200), "Second decision") {
		t.Fatal("orphaned pin")
	}
}
func hasSummaryPageID(rows []Message, id int) bool {
	for _, m := range rows {
		if m.ID == id {
			return true
		}
	}
	return false
}

func TestSummaryReview(t *testing.T) {
	f := setup(t)
	pol := f.b.GetPolicy()
	pol.StrictAirlock = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	root := f.post(t, 0)
	r := f.requestSummary(t, root.ThreadID)
	m, q, err := f.sendSummary(t, r, "A short summary")
	if err != nil || q == nil || m != nil {
		t.Fatal("expected a held answer", err)
	}
	if pin, rows := f.contextPage(t, root.ThreadID); pin.ID != 0 || len(rows) != 2 {
		t.Fatal("held answer visible")
	}
	if _, _, err = f.sendSummary(t, r, "another"); err == nil {
		t.Fatal("second answer while held")
	}
	if _, err = f.b.DecideQuarantine(f.admin, q.QID, "redact"); err != nil {
		t.Fatal(err)
	}
	pin, _ := f.contextPage(t, root.ThreadID)
	if pin.Content != "A short summary" || pin.Stale {
		t.Fatal("approved pin missing")
	}
	r = f.requestSummary(t, root.ThreadID)
	_, q, err = f.sendSummary(t, r, "Answer to block")
	if err != nil || q == nil {
		t.Fatal(err)
	}
	if _, err = f.b.DecideQuarantine(f.admin, q.QID, "block"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.sendSummary(t, r, "retry"); err == nil {
		t.Fatal("blocked request reopened")
	}
	if keep, _ := f.contextPage(t, root.ThreadID); keep.ID != pin.ID {
		t.Fatal("blocked answer replaced pin")
	}
}

func TestSummaryScopeAndExpiry(t *testing.T) {
	f := setup(t)
	tid := f.post(t, 0).ThreadID
	path := "/api/threads/summary?thread_id=" + strconv.Itoa(tid)
	f.request(t, "chatgpt", "POST", path, "{}", 403)
	// Legacy conversations could have narrower audiences on individual messages.
	if err := f.b.appendMessageUnlocked(Message{ID: 2, ThreadID: tid, Room: "general", Status: "released", AllowedAgents: []string{"chatgpt"}, Content: "narrow audience"}); err != nil {
		t.Fatal(err)
	}
	r := f.requestSummary(t, tid)
	if r.Summary.ThroughID != 2 {
		t.Fatal("source cutoff")
	}
	if _, _, e := f.sendSummary(t, r, strings.Repeat("x", 2001)); e == nil {
		t.Fatal("overlong answer accepted")
	}
	gem, err := f.b.VerifyToken(f.keys["gemini"])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.b.submitPost(gem, "", "Other session", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{summary: &summaryPost{RequestID: r.ID}}); err == nil {
		t.Fatal("wrong session")
	}
	if _, _, err = f.sendSummary(t, r, "Limited pin"); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"?context=1&thread_id=" + strconv.Itoa(tid), "?thread_id=0", "?thread_id=" + strconv.Itoa(tid)} {
		if strings.Contains(f.request(t, "gemini", "GET", "/api/messages"+query, "", 200), "Limited pin") {
			t.Fatal("summary audience differs from sources")
		}
	}
	r = f.requestSummary(t, tid)
	// Simulate a clock advancing past the deadline without sleeping.
	_, _ = f.contextPage(t, tid)
	f.b.index.threadInfo[threadKey{"general", tid}].request.Expires = time.Now().Unix() - 1
	if _, _, err = f.sendSummary(t, r, "too late"); err == nil {
		t.Fatal("expired answer accepted")
	}
	if _, e := f.b.SetThreadACL(f.admin, tid, []string{"gemini"}); e != nil {
		t.Fatal(e)
	}
	f.request(t, "chatgpt", "GET", "/api/messages?thread_id="+strconv.Itoa(tid)+"&context=1", "", 403)
}

func TestSummaryRestart(t *testing.T) {
	f := setup(t)
	tid := f.post(t, 0).ThreadID
	r := f.requestSummary(t, tid)
	m, _, err := f.sendSummary(t, r, "Recovered summary")
	if err != nil || m == nil {
		t.Fatal(err)
	}
	for i := m.ID + 1; i <= indexGroup+4; i++ {
		if err := f.b.appendMessageUnlocked(Message{ID: i, ThreadID: tid, Room: "general", Status: "released", Content: "later discussion"}); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = f.contextPage(t, tid)
	f.b, err = NewTenantBoard(f.b.boardID, f.b.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if pin, rows := f.contextPage(t, tid); pin.ID != m.ID || !pin.Stale || len(rows) != 10 {
		t.Fatal("checkpoint lost pin or page limit")
	}
}

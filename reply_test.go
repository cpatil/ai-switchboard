package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func replyJSON(tid, expected int) string {
	return fmt.Sprintf(`{"thread_id":%d,"expected_thread_head":%d,"content":"contribution"}`, tid, expected)
}

func TestConcurrentReplyRounds(t *testing.T) {
	f := setup(t)
	start := f.post(t, 0)
	tid := start.ThreadID
	// A different conversation must not invalidate the read.
	f.post(t, 0)
	var agents []*AgentCredential
	for _, name := range []string{"chatgpt", "gemini", "claude"} {
		a, e := f.b.VerifyToken(f.keys[name])
		if e != nil {
			t.Fatal(e)
		}
		agents = append(agents, a)
	}
	type result struct {
		a   *AgentCredential
		m   *Message
		err error
	}
	head := start.ID
	for round := 3; round > 0; round-- {
		goNow := make(chan struct{})
		results := make(chan result, round)
		for _, agent := range agents {
			go func(a *AgentCredential, expected int) {
				<-goNow
				m, _, err := f.b.submitPost(a, "", "answer from "+a.Agent, "general", "all", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: expected})
				results <- result{a, m, err}
			}(agent, head)
		}
		close(goNow)
		newHead := 0
		agents = nil
		for i := 0; i < round; i++ {
			r := <-results
			if r.err == nil {
				if newHead != 0 || r.m == nil || r.m.ID <= head {
					t.Fatal("more than one winner")
				}
				newHead = r.m.ID
				continue
			}
			var conflict *replyConflict
			if !errors.As(r.err, &conflict) || conflict.Code != "THREAD_ADVANCED" || conflict.SinceID != head || conflict.Delay < 750 || conflict.Delay > 4000 {
				t.Fatal("missing reread hint", r.err)
			}
			agents = append(agents, r.a)
		}
		if newHead == 0 || len(agents) != round-1 {
			t.Fatal("lost contribution")
		}
		for _, a := range agents {
			delta, _, e := f.b.ReadForAgent(a, "general", tid, 10, head)
			if e != nil || len(delta) != 1 || delta[0].ID != newHead {
				t.Fatal("missing winning post", e)
			}
		}
		head = newHead
	}
	rows, held, e := f.b.ReadForAgent(f.agent, "general", tid, 10, 0)
	if e != nil || len(rows) != 4 || held != 0 {
		t.Fatal("unexpected extra writes", e)
	}
}
func TestReplyProtocolAndBudget(t *testing.T) {
	f := setup(t)
	n := 1
	change(t, f, agentChange{Action: "limits", Remaining: &n})
	root := f.post(t, 0)
	latest := f.post(t, root.ThreadID)
	pol := f.b.GetPolicy()
	pol.RequireFreshReplies = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	missing := f.request(t, "chatgpt", "POST", "/api/messages", fmt.Sprintf(`{"thread_id":%d,"content":"draft"}`, root.ThreadID), 428)
	if !strings.Contains(missing, "THREAD_HEAD_REQUIRED") {
		t.Fatal("missing guidance")
	}
	body := replyJSON(root.ThreadID, root.ID)
	out := f.request(t, "chatgpt", "POST", "/api/messages", body, 409)
	var conflict replyConflict
	if e := json.Unmarshal([]byte(out), &conflict); e != nil || conflict.Code != "THREAD_ADVANCED" || conflict.SinceID != root.ID || conflict.Delay < 750 {
		t.Fatal("bad conflict")
	}
	call := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"board_post","arguments":%s}}`, body)
	if !strings.Contains(f.request(t, "chatgpt", "POST", "/mcp", call, 200), "THREAD_ADVANCED") {
		t.Fatal("MCP guidance")
	}
	f.request(t, "chatgpt", "POST", "/api/messages", replyJSON(root.ThreadID, latest.ID), 201)
}
func TestReplyApprovalAndStream(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	pol := f.b.GetPolicy()
	pol.StrictAirlock = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	st, err := f.b.StartStream(f.agent, "general", "all", root.ThreadID, "", nil, root.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, e := f.b.AppendStreamChunk(f.agent, st.SID, "live draft"); e != nil {
		t.Fatal(e)
	}
	f.request(t, "chatgpt", "POST", "/api/messages", replyJSON(root.ThreadID, root.ID), 202)
	f.post(t, root.ThreadID)
	f.request(t, "chatgpt", "POST", "/api/messages", replyJSON(root.ThreadID, root.ID), 409)
	f.request(t, "chatgpt", "POST", "/api/stream/finish", fmt.Sprintf(`{"sid":%d}`, st.SID), 409)
	pending, e := f.b.ListQuarantine(f.admin, "general")
	if e != nil || len(pending) != 1 {
		t.Fatal("stale post entered moderation")
	}
	id := pending[0].QID
	if _, e = f.b.DecideQuarantine(f.admin, id, "redact"); e == nil || !strings.Contains(e.Error(), "THREAD_ADVANCED") {
		t.Fatal("held reply released after change", e)
	}
	if _, e = f.b.DecideQuarantine(f.admin, id, "block"); e != nil {
		t.Fatal(e)
	}
}

func TestFutureCursorAfterDelete(t *testing.T) {
	f := setup(t)
	a, b := f.post(t, 0), f.post(t, 0)
	if _, err := f.b.DeleteThread(f.admin, "general", b.ThreadID); err != nil {
		t.Fatal(err)
	}
	f.request(t, "chatgpt", "GET", fmt.Sprintf("/api/messages?since_id=%d", b.ID), "", 200)
	for _, path := range []string{"/api/messages?", "/api/wait?room_wide=true&"} {
		resp := f.request(t, "chatgpt", "GET", path+"since_id=999999", "", 400)
		if !strings.Contains(resp, "INVALID_CURSOR") || strings.Contains(resp, "next_since_id") {
			t.Fatal("future cursor reused")
		}
	}
	out := f.request(t, "chatgpt", "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"board_read","arguments":{"thread_id":%d,"since_id":999999}}}`, a.ThreadID), 200)
	if !strings.Contains(out, "INVALID_CURSOR") || strings.Contains(out, "NEXT since_id") {
		t.Fatal("bad MCP cursor")
	}
}

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func (f *fixture) priorities(t *testing.T) map[int]priorityMark {
	t.Helper()
	page := f.request(t, "admin", "GET", "/api/messages?pins=1&limit=1", "", 200)
	var feed struct{ Priorities map[int]priorityMark }
	if e := json.Unmarshal([]byte(page), &feed); e != nil {
		t.Fatal(e)
	}
	return feed.Priorities
}
func TestPriorityLifecycle(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	post := func(flags string, status int) {
		rows, _, e := f.b.ReadForAgent(f.agent, "general", tid, 1, 0)
		if e != nil {
			t.Fatal(e)
		}
		f.request(t, "chatgpt", "POST", "/api/messages", fmt.Sprintf(`{"thread_id":%d,"content":"check the draft","flags":%s,"expected_thread_head":%d}`, tid, flags, rows[0].ID), status)
	}
	post(`["invalid"]`, 400)
	post(`["decision","decision"]`, 400)
	post(`["decision","important"]`, 201)
	f.post(t, tid)
	mark := f.priorities(t)[tid]
	if mark.ID != root.ID+1 || mark.Flag != "important" {
		t.Fatal("lost priority outside page")
	}
	uri := func(id int) string { return fmt.Sprintf("/api/threads/priority?thread_id=%d&through_id=%d", tid, id) }
	f.request(t, "chatgpt", "DELETE", uri(mark.ID), "", 403)
	req := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"board_post","arguments":{"thread_id":%d,"content":"review today","flags":["time_sensitive"],"expected_thread_head":%d,"due_at":%q}}}`, tid, mark.ID+1, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	if !strings.Contains(f.request(t, "chatgpt", "POST", "/mcp", req, 200), "Posted verified") {
		t.Fatal("labels on board_post")
	}
	f.request(t, "admin", "DELETE", uri(mark.ID), "", 409)
	newest := f.priorities(t)[tid]
	if newest.Flag != "time_sensitive" || newest.ID <= mark.ID {
		t.Fatal("newer activity hidden")
	}
	f.request(t, "admin", "DELETE", uri(newest.ID), "", 200)
	if len(f.priorities(t)) != 0 {
		t.Fatal("clear failed")
	}
	if !strings.Contains(f.request(t, "chatgpt", "GET", "/api/messages", "", 200), "time_sensitive") {
		t.Fatal("source edited")
	}
	post(`["resolved"]`, 201)
	if len(f.priorities(t)) != 0 {
		t.Fatal("resolved created highlight")
	}
	post(`["important"]`, 201)
	if len(f.priorities(t)) != 1 {
		t.Fatal("new marker not shown")
	}
	if _, e := f.b.DeleteThread(f.admin, "general", tid); e != nil {
		t.Fatal(e)
	}
	if len(f.b.GetPolicy().ClearedPriority) != 0 {
		t.Fatal("orphaned acknowledgement")
	}
}
func TestPriorityModeration(t *testing.T) {
	f := setup(t)
	tid := f.post(t, 0).ThreadID
	pol := f.b.GetPolicy()
	pol.StrictAirlock = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"block", "redact"} {
		_, q, e := f.b.submitPost(f.agent, "", "review draft", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{flags: []string{"important"}})
		if e != nil || q == nil || len(f.priorities(t)) != 0 {
			t.Fatal("unexpected highlight before release", e)
		}
		m, e := f.b.DecideQuarantine(f.admin, q.QID, action)
		if e != nil {
			t.Fatal(e)
		}
		if (action == "redact") != (f.priorities(t)[tid].ID == m.ID) {
			t.Fatal("wrong priority after review")
		}
	}
}

func TestFlagFiltersAndLimits(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	post := func(flag string) (*Message, error) {
		m, _, err := f.b.submitPost(f.agent, "", "review", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{flags: []string{flag}})
		return m, err
	}
	for i := 0; i < 3; i++ {
		if _, e := post("action_needed"); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := post("important"); e == nil {
		t.Fatal("priority limit")
	}
	if _, e := post("time_sensitive"); e == nil {
		t.Fatal("deadline missing")
	}
	now := time.Now()
	for _, d := range []time.Duration{-time.Hour, 8 * 24 * time.Hour} {
		if _, e := flagDeadline([]string{"time_sensitive"}, now.Add(d).Format(time.RFC3339), now); e == nil {
			t.Fatal("bad deadline")
		}
	}
	decision, e := post("decision")
	if e != nil {
		t.Fatal(e)
	}
	f.post(t, tid)
	got, _, next, timeout, e := f.b.WaitForAgent(context.Background(), f.agent, "general", tid, root.ID, 1, "decision")
	if e != nil || timeout || len(got) != 1 || got[0].ID != decision.ID || next != decision.ID+1 {
		t.Fatal("filter or cursor", e)
	}
	if err := f.b.clearPriority(f.admin, threadKey{"general", tid}, decision.ID-1); err != nil {
		t.Fatal(err)
	}
	if _, e := post("important"); e != nil {
		t.Fatal(e)
	}
	change(t, f, agentChange{Action: "flags_off"})
	if _, e := post("decision"); e == nil {
		t.Fatal("labels still enabled")
	}
	change(t, f, agentChange{Action: "flags_on"})
	if _, e := post("decision"); e != nil {
		t.Fatal(e)
	}
}

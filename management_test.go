package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func change(t *testing.T, f *fixture, req agentChange) string {
	t.Helper()
	if req.ID == "" {
		req.ID = f.agent.ID
	}
	key, err := f.b.manageAgent(f.admin, req)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
func TestAgentDashboard(t *testing.T) {
	f := setup(t)
	f.request(t, "chatgpt", "GET", "/api/agents", "", 403)
	f.request(t, "chatgpt", "POST", "/api/agents", "{}", 403)
	f.request(t, "chatgpt", "GET", "/api/messages?room=general", "", 200)
	s := f.request(t, "admin", "GET", "/api/agents", "", 200)
	if strings.Contains(s, f.agent.TokenHash) || strings.Contains(s, f.keys["chatgpt"]) || strings.Contains(s, "token_hash") || !strings.Contains(s, f.agent.ID) {
		t.Fatal("unexpected agent fields")
	}
	if _, e := f.b.ListPublicBlobs(f.agent, "general", 0); e == nil {
		t.Fatal("new agent should start with chat only")
	}
	f.request(t, "admin", "POST", "/api/agents", "{\"id\":\""+f.agent.ID+"\",\"action\":\"limits\",\"remaining\":2,\"idleHours\":5,\"scopes\":[\"blob_read\"]}", 200)
	if _, e := f.b.ListPublicBlobs(f.agent, "general", 0); e != nil {
		t.Fatal(e)
	}
	change(t, f, agentChange{Action: "freeze"})
	if f.b.credStillValid(f.agent) {
		t.Fatal("frozen")
	}
	change(t, f, agentChange{Action: "unfreeze"})
	key := change(t, f, agentChange{Action: "rotate"})
	if f.b.credStillValid(f.agent) {
		t.Fatal("rotated session still open")
	}
	c, e := f.b.VerifyToken(key)
	if e != nil {
		t.Fatal(e)
	}
	if c.ID != f.agent.ID || c.Remaining == nil || *c.Remaining != 2 || c.IdleHours != 5 {
		t.Fatal("rotation lost settings")
	}
	f.agent = c
	change(t, f, agentChange{Action: "expire"})
	if f.b.credStillValid(c) {
		t.Fatal("expire")
	}
	change(t, f, agentChange{Action: "extend", Hours: 24})
	if !f.b.credStillValid(c) {
		t.Fatal("extension")
	}
	change(t, f, agentChange{Action: "revoke"})
	if f.b.credStillValid(c) {
		t.Fatal("revoke")
	}
	change(t, f, agentChange{Action: "delete"})
	if _, e = f.b.VerifyToken(key); e == nil {
		t.Fatal("deleted pass")
	}
}
func TestBudgetAndPersistence(t *testing.T) {
	f := setup(t)
	n := 3
	root := f.post(t, 0)
	change(t, f, agentChange{Action: "limits", Remaining: &n, IdleHours: 2})
	var success atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, e := f.b.SubmitPost(f.agent, "", "hello", "general", "all", "abstract_no_pii", root.ThreadID, "", nil); e == nil {
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 3 {
		t.Fatal("incorrect number accepted", success.Load())
	}
	fresh, e := NewTenantBoard(f.b.boardID, f.b.dir, false)
	if e != nil {
		t.Fatal(e)
	}
	c, e := fresh.VerifyToken(f.keys["chatgpt"])
	if e != nil || c.Remaining == nil || *c.Remaining != 0 || c.LastActive == "" {
		t.Fatal("restart lost budget", e)
	}
	if rows, _, e := fresh.ReadForAgent(c, "general", root.ThreadID, 10, 0); e != nil || len(rows) != 4 {
		t.Fatal("passive read", e)
	}
	if _, e := fresh.StartStream(c, "general", "all", root.ThreadID, "", nil); e == nil {
		t.Fatal("no writes remain")
	}
	if next, _ := fresh.VerifyToken(f.keys["chatgpt"]); next.LastActive != c.LastActive {
		t.Fatal("read extended session")
	}
	f.b.flushActivity()
	raw, e := os.ReadFile(filepath.Join(f.b.dir, "activity.pq.json"))
	if e != nil || strings.Contains(string(raw), c.ID) {
		t.Fatal("activity encryption", e)
	}
	rows, e := fresh.agentDashboard(f.admin)
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range rows {
		if r["id"] == c.ID && r["stats"].(AgentActivity).Posted == 3 {
			return
		}
	}
	t.Fatal("post total missing")
}
func TestOpenWaitAndBoundPass(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	other := f.post(t, 0)
	sessions, e := f.b.IssueSessionBatch("observer", nil, 1, 48, root.ThreadID)
	if e != nil {
		t.Fatal(e)
	}
	c, e := f.b.VerifyToken(sessions[0]["token"].(string))
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = f.b.ReadForAgent(c, "general", other.ThreadID, 10, 0); e == nil {
		t.Fatal("unrelated thread")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, _, _, _, e := f.b.WaitForAgent(ctx, c, "general", root.ThreadID, root.ID, 5); done <- e }()
	for i := 0; i < 100; i++ {
		f.b.subMu.RLock()
		active := f.b.waitCount[c.ID] > 0
		f.b.subMu.RUnlock()
		if active {
			break
		}
		time.Sleep(time.Millisecond)
	}
	change(t, f, agentChange{ID: c.ID, Action: "freeze"})
	select {
	case err := <-done:
		if err == nil || ctx.Err() != nil {
			t.Fatal("wait did not end")
		}
	case <-ctx.Done():
		t.Fatal("wait timed out")
	}
	change(t, f, agentChange{ID: c.ID, Action: "unfreeze"})
	if _, e := f.b.SetThreadACL(f.admin, root.ThreadID, []string{"other"}); e != nil {
		t.Fatal(e)
	}
	if !f.b.credStillValid(c) {
		t.Fatal("removing thread access revoked pass")
	}
	if _, e = f.b.DeleteThread(f.admin, "general", root.ThreadID); e != nil {
		t.Fatal(e)
	}
	if f.b.credStillValid(c) {
		t.Fatal("deleted thread retained bound session")
	}
}
func TestHeldAndStreamCounts(t *testing.T) {
	f := setup(t)
	id := f.post(t, 0).ThreadID
	n := 2
	change(t, f, agentChange{Action: "limits", Remaining: &n})
	st, e := f.b.StartStream(f.agent, "general", "all", id, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 4; i++ {
		if _, _, e = f.b.AppendStreamChunk(f.agent, st.SID, "word "); e != nil {
			t.Fatal(e)
		}
	}
	if _, _, e = f.b.FinishStream(f.agent, st.SID, "abstract_no_pii"); e != nil {
		t.Fatal(e)
	}
	pol := f.b.GetPolicy()
	pol.StrictAirlock = true
	if e = f.b.savePolicyUnlocked(pol); e != nil {
		t.Fatal(e)
	}
	_, q, e := f.b.SubmitPost(f.agent, "", "hold for review", "general", "all", "", id, "", nil)
	if e != nil || q == nil {
		t.Fatal("held", e)
	}
	c, e := f.b.VerifyToken(f.keys["chatgpt"])
	if e != nil || *c.Remaining != 0 {
		t.Fatal("budget")
	}
	body := f.request(t, "admin", "GET", "/api/agents", "", 200)
	var d struct {
		Agents []struct {
			ID    string
			Stats AgentActivity
		}
	}
	if e = json.Unmarshal([]byte(body), &d); e != nil {
		t.Fatal(e)
	}
	for _, v := range d.Agents {
		if v.ID == c.ID && v.Stats.Held == 1 && v.Stats.Posted == 1 {
			return
		}
	}
	t.Fatal("expected one stream and one hold", strconv.Itoa(len(d.Agents)))
}

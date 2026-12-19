package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type fixture struct {
	b            *Board
	h            http.Handler
	admin, agent *AgentCredential
	keys         map[string]string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	h, err := NewServerHub(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	tt, err := h.EnsureTenants([]string{"owner@example.org"}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := h.GetBoard(tt[0].Entry.BoardID)
	if err != nil {
		t.Fatal(err)
	}
	pol := b.GetPolicy()
	pol.NotifyEnabled = false
	if err = b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	keys := tt[0].Tokens
	admin, err := b.VerifyToken(keys["admin"])
	if err != nil {
		t.Fatal(err)
	}
	agent, err := b.VerifyToken(keys["chatgpt"])
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{b, buildHubHandler(h, "https://example.org"), admin, agent, keys}
}
func (f *fixture) request(t *testing.T, actor, method, url, body string, status int) string {
	t.Helper()
	req := httptest.NewRequest(method, "https://example.org/b/"+f.b.boardID+url, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.keys[actor])
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	if w.Code != status {
		t.Fatalf("%s %s got %d want %d", method, url, w.Code, status)
	}
	return w.Body.String()
}
func (f *fixture) post(t *testing.T, id int) *Message {
	t.Helper()
	m, q, err := f.b.SubmitPost(f.admin, "", "ordinary test message", "general", "all", "abstract_no_pii", id, "Topic", nil)
	if err != nil || q != nil || m == nil {
		t.Fatalf("post %v", err)
	}
	return m
}
func TestDeleteConversation(t *testing.T) {
	f := setup(t)
	b := f.b
	keep := f.post(t, 0)
	root := f.post(t, 0)
	last := f.post(t, root.ThreadID)
	id := strconv.Itoa(root.ThreadID)
	url := "/api/threads?room=general&thread_id=" + id
	f.request(t, "chatgpt", "DELETE", url, "", 403)
	f.request(t, "admin", "DELETE", "/api/threads?room=general&thread_id=0", "", 400)
	f.request(t, "admin", "DELETE", "/api/messages?room=general&thread_id="+id, "", 400)
	f.request(t, "admin", "DELETE", strings.Replace(url, "general", "elsewhere", 1), "", 404)
	if _, err := b.SetThreadACL(f.admin, root.ThreadID, []string{"chatgpt"}); err != nil {
		t.Fatal(err)
	}
	st, err := b.StartStream(f.agent, "general", "all", root.ThreadID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.saveQuarantineUnlocked([]QuarantinedPost{{QID: 121, Room: "general", ThreadID: root.ThreadID}, {QID: 122, Room: "general", ThreadID: keep.ThreadID}}); err != nil {
		t.Fatal(err)
	}
	f.request(t, "admin", "DELETE", url, "", 200)
	f.request(t, "admin", "DELETE", url, "", 404)
	if _, ok := b.GetPolicy().ThreadACLs[id]; ok {
		t.Fatal("stale ACL")
	}
	q, _ := b.ListQuarantine(f.admin, "general")
	if len(q) != 1 || q[0].QID != 122 {
		t.Fatal("held items")
	}
	f.request(t, "chatgpt", "POST", "/api/stream/finish", fmt.Sprintf("{\"sid\":%d}", st.SID), 404)
	for _, n := range []string{id, "999999"} {
		body := "{\"thread_id\":" + n + ",\"content\":\"test reply\"}"
		for _, path := range []string{"/api/messages", "/api/stream/start"} {
			if s := f.request(t, "chatgpt", "POST", path, body, 404); !strings.Contains(s, "THREAD_NOT_FOUND") {
				t.Fatal("missing code")
			}
		}
		out, err := handleMCPPayload(context.Background(), b, f.agent, []byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"board_post\",\"arguments\":"+body+"}}"))
		raw, _ := json.Marshal(out)
		if err != nil || !strings.Contains(string(raw), "THREAD_NOT_FOUND") || !strings.Contains(string(raw), "\"isError\":true") {
			t.Fatalf("missing MCP guidance: %v %.200s", err, raw)
		}
	}
	got, _, err := b.ReadForAgent(f.admin, "general", 0, 20, 0)
	if err != nil || len(got) != 1 || got[0].ID != keep.ID {
		t.Fatal("other conversation changed", err)
	}
	m := f.post(t, 0)
	if m.ID <= last.ID || m.ThreadID <= root.ThreadID {
		t.Fatal("cursor reused")
	}
	f.post(t, keep.ThreadID)
}
func TestFreshStreamAndDeleteRace(t *testing.T) {
	f := setup(t)
	st, err := f.b.StartStream(f.agent, "general", "all", 0, "Fresh", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.b.AppendStreamChunk(f.agent, st.SID, "Synthetic"); err != nil {
		t.Fatal(err)
	}
	m, _, err := f.b.FinishStream(f.agent, st.SID, "abstract_no_pii")
	if err != nil || m == nil || m.ThreadID != st.ThreadID {
		t.Fatal("fresh stream failed", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := f.b.SubmitPost(f.agent, "", "reply", "general", "all", "abstract_no_pii", m.ThreadID, "", nil)
			var missing *threadMissing
			if err != nil && !errors.As(err, &missing) {
				t.Error(err)
			}
		}()
	}
	if _, err = f.b.DeleteThread(f.admin, "general", m.ThreadID); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if rows, _, err := f.b.ReadForAgent(f.admin, "general", 0, 10, 0); err != nil || len(rows) != 0 {
		t.Fatal("resurrected", err)
	}
}
func TestPageAndRecovery(t *testing.T) {
	f := setup(t)
	b := f.b
	for i := 1; i <= indexGroup+5; i++ {
		m := Message{ID: i, ThreadID: 1, Room: "general", Content: "synthetic body", Status: "released"}
		if i == 130 {
			m.ThreadID = 2
			m.AllowedAgents = []string{"other"}
		}
		if err := b.appendMessageUnlocked(m); err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		rows, _, err := b.readPage(f.agent, "general", 0, 3, 128, 0)
		if err != nil || len(rows) != 3 || rows[0].ID != 129 || rows[1].ID != 131 || rows[2].ID != 132 || rows[0].Content != "synthetic body" {
			t.Fatal("forward page", err)
		}
		old, _, err := b.readPage(f.agent, "general", 0, 3, 0, 129)
		if err != nil || len(old) != 3 || old[0].ID != 126 || old[2].ID != 128 {
			t.Fatal("history", err)
		}
	}
	check()
	path := b.checkpointPath(0)
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), "synthetic") {
		t.Fatal("checkpoint", err)
	}
	b, err = NewTenantBoard(b.boardID, b.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(b.messagesPath)
	ix := &messageIndex{roots: map[threadKey]int{}}
	if b.restoreIndex(ix, fi) == 0 || len(ix.meta) != indexGroup {
		t.Fatal("cold restore")
	}
	check()
	if err := os.WriteFile(path, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	b.index = nil
	check()
	if _, err := b.DeleteThread(f.admin, "general", 1); err != nil {
		t.Fatal(err)
	}
	rows, _, err := b.ReadForAgent(f.admin, "general", 0, 200, 0)
	if err != nil || len(rows) != 1 || rows[0].ID != 130 {
		t.Fatal("invalidated index", err)
	}
}

func TestRestartRestoresLogBoundary(t *testing.T) {
	f := setup(t)
	a := f.post(t, 0)
	b := f.b
	raw, e := os.ReadFile(b.messagesPath)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(b.messagesPath, raw[:len(raw)-1], 0600); e != nil {
		t.Fatal(e)
	}
	b, e = NewTenantBoard(b.boardID, b.dir, false)
	if e != nil {
		t.Fatal(e)
	}
	if x, e := os.ReadFile(b.messagesPath); e != nil || string(x) != string(raw) {
		t.Fatal("lost complete record")
	}
	if e = os.WriteFile(b.messagesPath, append(raw, []byte("{\"v\":")...), 0600); e != nil {
		t.Fatal(e)
	}
	b, e = NewTenantBoard(b.boardID, b.dir, false)
	if e != nil {
		t.Fatal(e)
	}
	if x, e := os.ReadFile(b.messagesPath); e != nil || string(x) != string(raw) {
		t.Fatal("torn suffix not recovered")
	}
	if files, _ := filepath.Glob(filepath.Join(b.dir, ".interrupted-*")); len(files) != 1 {
		t.Fatal("suffix not preserved")
	}
	f.b = b
	if f.post(t, a.ThreadID).ID != a.ID+1 {
		t.Fatal("bad next ID")
	}
}
func TestFinishInterruptedPrune(t *testing.T) {
	f := setup(t)
	b := f.b
	f.post(t, 0)
	if err := os.WriteFile(b.messagesPath+".prune", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.messagesPath+".commit", []byte("ready\n"), 0600); err != nil {
		t.Fatal(err)
	}
	b, e := NewTenantBoard(b.boardID, b.dir, false)
	if e != nil {
		t.Fatal(e)
	}
	rows, _, e := b.ReadForAgent(f.admin, "general", 0, 10, 0)
	if e != nil || len(rows) != 0 {
		t.Fatal("pending commit not recovered", e)
	}
}
func TestDeleteFilesAndHistory(t *testing.T) {
	f := setup(t)
	b := f.b
	m := f.post(t, 0)
	next := f.post(t, 0)
	paths := []string{"blb_first", "blb_next"}
	var blobs []BlobRecord
	for i, root := range []*Message{m, next} {
		blobs = append(blobs, BlobRecord{NumID: i + 1, ThreadID: root.ThreadID, Room: "general", BlobID: paths[i], Backend: "local"})
		if err := os.WriteFile(filepath.Join(b.localBlobsDir, paths[i]+".enc"), []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if e := b.saveBlobsUnlocked(blobs); e != nil {
		t.Fatal(e)
	}
	if e := b.saveSealedUnlocked([]SealedSecret{{NumericID: 1, ThreadID: m.ThreadID}, {NumericID: 2, ThreadID: next.ThreadID}}); e != nil {
		t.Fatal(e)
	}
	if _, e := b.DeleteThread(f.admin, "general", m.ThreadID); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(b.localBlobsDir, paths[0]+".enc")); !os.IsNotExist(e) {
		t.Fatal("file left")
	}
	if q, e := b.loadBlobsUnlocked(); e != nil || len(q) != 1 || q[0].ThreadID != next.ThreadID {
		t.Fatal("other attachment")
	}
	if q, e := b.loadSealedUnlocked(); e != nil || len(q) != 1 || q[0].ThreadID != next.ThreadID {
		t.Fatal("other binding")
	}
	for i := 0; i < maxHistory+10; i++ {
		b.note(f.agent.ID, "connect", "")
	}
	b.flushActivity()
	if len(b.activity.History) != maxHistory {
		t.Fatal("history not capped")
	}
}

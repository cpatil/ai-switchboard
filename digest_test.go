package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestDigestVisibilityAndResolution(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	s := f.request(t, "chatgpt", "POST", "/api/messages", fmt.Sprintf(`{"thread_id":%d,"expected_thread_head":%d,"flags":["open_question"],"content":"Which draft?\nDetails stay in the original."}`, tid, root.ID), 201)
	if !strings.Contains(s, "open_question") {
		t.Fatal("missing label")
	}
	d, err := f.b.digest(f.agent, "general", tid, 0)
	if err != nil || len(d.Rows) != 1 || d.Rows[0].Note != "Which draft?" || len(d.Uncovered) != 1 || d.Uncovered[0] != root.ID {
		t.Fatal("incorrect summary", err)
	}
	q := d.Rows[0].ID
	other, err := f.b.VerifyToken(f.keys["gemini"])
	if err != nil {
		t.Fatal(err)
	}
	opts := postOptions{expectedHead: q, flags: []string{"resolved"}, resolves: q}
	if _, _, err = f.b.submitPost(other, "", "Draft B", "general", "all", "abstract_no_pii", tid, "", nil, opts); err == nil {
		t.Fatal("another writer closed the item")
	}
	m, _, err := f.b.submitPost(f.agent, "", "Draft A", "general", "all", "abstract_no_pii", tid, "", nil, opts)
	if err != nil || m == nil {
		t.Fatal("resolution failed", err)
	}
	d, err = f.b.digest(f.agent, "general", tid, 0)
	if err != nil || len(d.Rows) != 2 || d.Rows[0].Resolves != q || d.Rows[1].ClosedBy != m.ID {
		t.Fatal("resolution missing", err)
	}
	if _, e := f.b.SetThreadACL(f.admin, tid, []string{"chatgpt"}); e != nil {
		t.Fatal(e)
	}
	if _, e := f.b.digest(other, "general", tid, 0); e == nil {
		t.Fatal("changed audience ignored")
	}
	out := f.request(t, "chatgpt", "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_digest","arguments":{"thread_id":%d}}}`, tid), 200)
	if !strings.Contains(out, "Which draft?") || strings.Contains(out, "Details stay") {
		t.Fatal("unexpected MCP extract")
	}
	if _, e := f.b.DeleteThread(f.admin, "general", tid); e != nil {
		t.Fatal(e)
	}
	f.request(t, "admin", "GET", fmt.Sprintf("/api/threads/digest?thread_id=%d", tid), "", 404)
}

func TestDigestPagingAndModeration(t *testing.T) {
	f := setup(t)
	tid := f.post(t, 0).ThreadID
	for i := 0; i < 16; i++ {
		_, _, e := f.b.submitPost(f.admin, "", fmt.Sprintf("Decision %d", i), "general", "all", "abstract_no_pii", tid, "", nil, postOptions{flags: []string{"decision"}})
		if e != nil {
			t.Fatal(e)
		}
	}
	pol := f.b.GetPolicy()
	pol.StrictAirlock = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	_, held, e := f.b.submitPost(f.agent, "", "pending note", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{flags: []string{"decision"}})
	if e != nil || held == nil {
		t.Fatal(e)
	}
	a, e := f.b.digest(f.agent, "general", tid, 0)
	if e != nil || len(a.Rows) != 12 || a.Before == 0 || a.Rows[0].Note != "Decision 15" {
		t.Fatal("unexpected first page", e)
	}
	second, e := f.b.digest(f.agent, "general", tid, a.Before)
	if e != nil || len(second.Rows) != 4 || second.Rows[0].Note != "Decision 3" || second.Before != 0 || len(second.Uncovered) != 1 {
		t.Fatal("older page", e)
	}
}

func TestOwnerReconfirmsAgainstExactHead(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	pol := f.b.GetPolicy()
	pol.StrictAirlock = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	_, q, e := f.b.submitPost(f.agent, "", "first draft", "general", "all", "abstract_no_pii", root.ThreadID, "", nil, postOptions{expectedHead: root.ID})
	if e != nil || q == nil {
		t.Fatal(e)
	}
	a := f.post(t, root.ThreadID)
	rows, err := f.b.ListQuarantine(f.admin, "general")
	if err != nil || len(rows) != 1 || rows[0].NewerCount != 1 || rows[0].CurrentHead != a.ID {
		t.Fatal("missing review hint", err)
	}
	b := f.post(t, root.ThreadID)
	if _, e = f.b.decideAtHead(f.admin, q.QID, "redact", a.ID, ""); e == nil {
		t.Fatal("stale confirmation accepted")
	}
	if _, e = f.b.decideAtHead(f.admin, q.QID, "redact", b.ID, ""); e != nil {
		t.Fatal(e)
	}
}

func TestLegacyReplyWarning(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	resp := f.request(t, "chatgpt", "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_post","arguments":{"thread_id":%d,"content":"legacy reply"}}}`, root.ThreadID), 200)
	if !strings.Contains(resp, "Legacy reply accepted") || !strings.Contains(resp, "Posted verified") {
		t.Fatal("migration warning missing")
	}
}

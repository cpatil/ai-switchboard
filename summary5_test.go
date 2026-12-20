package main

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Stage 5 (#500, #503): why no AI can summarize a thread, and the board-wide pause switch.

func (f *fixture) editAgents(t *testing.T, fn func([]AgentCredential) []AgentCredential) {
	t.Helper()
	if err := f.b.withLock(true, func() error {
		list, err := f.b.loadAgentsUnlocked()
		if err != nil {
			return err
		}
		return f.b.saveAgentsUnlocked(fn(list))
	}); err != nil {
		t.Fatal(err)
	}
}

// each applies fn to every agent credential (the owner's is left alone).
func (f *fixture) eachAgent(t *testing.T, fn func(a *AgentCredential)) {
	t.Helper()
	f.editAgents(t, func(list []AgentCredential) []AgentCredential {
		for i := range list {
			if list[i].Role != "admin" {
				fn(&list[i])
			}
		}
		return list
	})
}

func (f *fixture) narrowPost(t *testing.T, tid int, content string, to ...string) {
	t.Helper()
	if err := f.b.withLock(true, func() error {
		ix, err := f.b.indexUnlocked()
		if err != nil {
			return err
		}
		id := 1
		for _, h := range ix.meta {
			id = max(id, h.ID+1)
		}
		return f.b.appendMessageUnlocked(Message{ID: id, ThreadID: tid, Room: "general", Status: "released", AllowedAgents: to, Content: content, Sender: "admin"})
	}); err != nil {
		t.Fatal(err)
	}
}

type summary5Page struct {
	Agents   []summaryAgent
	Blockers []summaryBlocker
	raw      string
}

func (f *fixture) summary5(t *testing.T, tid int) summary5Page {
	t.Helper()
	raw := f.request(t, "admin", "GET", "/api/threads/summary?room=general&thread_id="+strconv.Itoa(tid), "", 200)
	var p summary5Page
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	p.raw = raw
	for name, key := range f.keys {
		if strings.Contains(raw, key) {
			t.Fatalf("the %s token is in the response", name)
		}
	}
	if strings.Contains(raw, "ab_") {
		t.Fatal("a credential-shaped string is in the response")
	}
	return p
}

// codes renders blockers compactly: code:handle[:thread][:override], disjoint as its groups.
func (p summary5Page) codes() string {
	var out []string
	for _, b := range p.Blockers {
		s := b.Code
		if b.Code == "disjoint" {
			var g []string
			for _, x := range b.Groups {
				g = append(g, strings.Join(x, "+"))
			}
			s += ":" + strings.Join(g, "|")
			if b.More > 0 {
				s += fmt.Sprintf(":+%d", b.More)
			}
		}
		if b.Handle != "" {
			s += ":" + b.Handle
		}
		if b.Thread > 0 {
			s += ":" + strconv.Itoa(b.Thread)
		}
		if b.Override {
			s += ":override"
		}
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

func TestSummary5Blockers(t *testing.T) {
	expired := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	t.Run("disjoint then override", func(t *testing.T) {
		f := setup(t)
		tid := f.post(t, 0).ThreadID
		f.narrowPost(t, tid, "for chatgpt", "chatgpt")
		f.narrowPost(t, tid, "for gemini only", "gemini")
		p := f.summary5(t, tid)
		if len(p.Agents) != 0 || p.codes() != "disjoint:chatgpt|gemini" || strings.Contains(p.raw, "thread_guest_list") {
			t.Fatalf("got %q", p.codes())
		}
		// A thread guest list replaces each post's audience: chatgpt may then write, and read the
		// post first sent only to gemini. Both halves are why the editor warns first (#503, #504).
		if _, err := f.b.SetThreadACL(f.admin, tid, []string{"chatgpt"}); err != nil {
			t.Fatal(err)
		}
		p = f.summary5(t, tid)
		if len(p.Agents) != 1 || p.Agents[0].Agent != "chatgpt" || strings.Contains(p.raw, `"blockers"`) {
			t.Fatalf("override: %s", p.raw)
		}
		if !strings.Contains(f.request(t, "chatgpt", "GET", "/api/messages?thread_id="+strconv.Itoa(tid), "", 200), "for gemini only") {
			t.Fatal("the guest list did not open the earlier post")
		}
	})
	t.Run("shared handle revoked", func(t *testing.T) {
		f := setup(t)
		tid := f.post(t, 0).ThreadID
		f.narrowPost(t, tid, "one", "chatgpt", "gemini")
		f.narrowPost(t, tid, "two", "gemini", "claude")
		f.eachAgent(t, func(a *AgentCredential) { a.Revoked = a.Revoked || a.Agent == "gemini" })
		if got := f.summary5(t, tid).codes(); got != "no_session:gemini" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("override with a topic exclusion", func(t *testing.T) {
		f := setup(t)
		tid := f.post(t, 0).ThreadID
		if _, err := f.b.SetThreadACL(f.admin, tid, []string{"claude"}); err != nil {
			t.Fatal(err)
		}
		f.restrictRooms(t, map[string][]string{"general": {"chatgpt", "chatgpt-2", "gemini"}})
		p := f.summary5(t, tid)
		if got := p.codes(); got != "topic_excluded:claude:override" || !strings.Contains(p.raw, `"thread_guest_list":["claude"]`) {
			t.Fatalf("got %q: %s", got, p.raw)
		}
	})
	t.Run("none left", func(t *testing.T) {
		f := setup(t)
		tid := f.post(t, 0).ThreadID
		f.eachAgent(t, func(a *AgentCredential) { a.Revoked = true })
		if got := f.summary5(t, tid).codes(); got != "none" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("board paused wins", func(t *testing.T) {
		f := setup(t)
		tid := f.post(t, 0).ThreadID
		f.eachAgent(t, func(a *AgentCredential) { a.ExpiresAt = expired })
		if err := f.b.SetLockdown(f.admin, true); err != nil {
			t.Fatal(err)
		}
		if got := f.summary5(t, tid).codes(); got != "board_paused" {
			t.Fatalf("got %q", got)
		}
		f.narrowPost(t, tid, "a", "chatgpt")
		f.narrowPost(t, tid, "b", "gemini")
		if got := f.summary5(t, tid).codes(); got != "board_paused" {
			t.Fatalf("disjoint while paused: %q", got)
		}
	})
	t.Run("open thread, one reason per handle, best session", func(t *testing.T) {
		f := setup(t)
		tid := f.post(t, 0).ThreadID
		var spare AgentCredential
		f.eachAgent(t, func(a *AgentCredential) {
			switch a.Agent {
			case "chatgpt":
				a.ExpiresAt = expired
				spare = *a
			case "chatgpt-2":
				a.BoundThread = tid + 40
			case "claude":
				a.Frozen = true
			case "gemini":
				zero := 0
				a.Remaining = &zero
			}
		})
		if got := f.summary5(t, tid).codes(); got != "expired:chatgpt,bound_elsewhere:chatgpt-2:"+strconv.Itoa(tid+40)+",session_paused:claude,budget:gemini" {
			t.Fatalf("got %q", got)
		}
		// A second chatgpt session that is paused but current is closer to eligible than the
		// expired one, so it is the one offered.
		spare.ID, spare.ExpiresAt, spare.Frozen = spare.ID+"x", "", true
		f.editAgents(t, func(list []AgentCredential) []AgentCredential { return append(list, spare) })
		p := f.summary5(t, tid)
		if p.Blockers[0].Code != "session_paused" || p.Blockers[0].Session.ID != spare.ID {
			t.Fatalf("best session: %s", p.raw)
		}
	})
	t.Run("open thread, one expired session, then extend", func(t *testing.T) {
		f := setup(t)
		tid := f.post(t, 0).ThreadID
		f.eachAgent(t, func(a *AgentCredential) {
			if a.Agent == "chatgpt" {
				a.ExpiresAt = expired
			} else {
				a.Revoked = true
			}
		})
		p := f.summary5(t, tid)
		if p.codes() != "expired:chatgpt" || p.Blockers[0].Session == nil || p.Blockers[0].Session.ID != f.agent.ID {
			t.Fatalf("got %s", p.raw)
		}
		f.request(t, "admin", "POST", "/api/agents", fmt.Sprintf(`{"id":%q,"action":"extend","hours":24}`, f.agent.ID), 200)
		if p = f.summary5(t, tid); len(p.Agents) != 1 || p.Agents[0].ID != f.agent.ID {
			t.Fatalf("after extend: %s", p.raw)
		}
	})
	// #549: a retried or duplicated Extend from Summarize adds 24 hours once, never twice.
	t.Run("extend with if_expired applies once", func(t *testing.T) {
		f := setup(t)
		f.eachAgent(t, func(a *AgentCredential) {
			if a.ID == f.agent.ID {
				a.ExpiresAt = expired
			}
		})
		body := fmt.Sprintf(`{"id":%q,"action":"extend","hours":24,"if_expired":true}`, f.agent.ID)
		first := f.request(t, "admin", "POST", "/api/agents", body, 200)
		if strings.Contains(first, "already_active") {
			t.Fatalf("first extend skipped: %s", first)
		}
		var after1 string
		f.eachAgent(t, func(a *AgentCredential) {
			if a.ID == f.agent.ID {
				after1 = a.ExpiresAt
			}
		})
		again := f.request(t, "admin", "POST", "/api/agents", body, 200)
		if !strings.Contains(again, `"already_active":true`) {
			t.Fatalf("second extend not recognised: %s", again)
		}
		f.eachAgent(t, func(a *AgentCredential) {
			if a.ID == f.agent.ID && a.ExpiresAt != after1 {
				t.Fatalf("second extend moved expiry %s -> %s", after1, a.ExpiresAt)
			}
		})
		// Without the flag the owner's own panel still extends an active session.
		f.request(t, "admin", "POST", "/api/agents", fmt.Sprintf(`{"id":%q,"action":"extend","hours":24}`, f.agent.ID), 200)
		f.eachAgent(t, func(a *AgentCredential) {
			if a.ID == f.agent.ID && a.ExpiresAt == after1 {
				t.Fatal("plain extend did nothing")
			}
		})
	})
	t.Run("errors", func(t *testing.T) {
		f := setup(t)
		tid := f.post(t, 0).ThreadID
		f.request(t, "chatgpt", "GET", "/api/threads/summary?room=general&thread_id="+strconv.Itoa(tid), "", 403)
		f.request(t, "admin", "GET", "/api/threads/summary?room=general&thread_id=999", "", 404)
		p := f.summary5(t, tid)
		if len(p.Agents) == 0 || strings.Contains(p.raw, `"blockers"`) {
			t.Fatalf("writers present: %s", p.raw)
		}
	})
}

func TestSummary5NoReleased(t *testing.T) {
	f := setup(t)
	tid := f.post(t, 0).ThreadID
	if err := f.b.withLock(true, func() error {
		ix, err := f.b.indexUnlocked()
		if err != nil {
			return err
		}
		k := threadKey{"general", tid}
		st := ix.threadInfo[k]
		st.lastID = 0
		ix.threadInfo[k] = st
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw := f.request(t, "admin", "GET", "/api/threads/summary?room=general&thread_id="+strconv.Itoa(tid), "", 400)
	if !strings.Contains(raw, `"code":"NO_RELEASED"`) {
		t.Fatalf("got %s", raw)
	}
}

func TestSummary5Lockdown(t *testing.T) {
	f := setup(t)
	f.request(t, "chatgpt", "POST", "/api/lockdown", `{"paused":true}`, 403)
	f.request(t, "admin", "GET", "/api/lockdown", "", 405)
	f.request(t, "admin", "POST", "/api/lockdown", `{}`, 400)
	f.request(t, "admin", "POST", "/api/lockdown", `not json`, 400)
	others := func() string {
		pol := f.b.GetPolicy()
		pol.EmergencyLockdown = false
		raw, _ := json.Marshal(pol)
		return string(raw)
	}
	before := others()
	for _, step := range []struct {
		body string
		want bool
	}{{`{"paused":true}`, true}, {`{"paused":true}`, true}, {`{"paused":false}`, false}, {`{"paused":false}`, false}} {
		raw := f.request(t, "admin", "POST", "/api/lockdown", step.body, 200)
		if !strings.Contains(raw, fmt.Sprintf(`"paused":%v`, step.want)) || f.b.GetPolicy().EmergencyLockdown != step.want {
			t.Fatalf("%s: %s", step.body, raw)
		}
		if others() != before {
			t.Fatalf("%s changed other policy fields", step.body)
		}
	}
	// While paused, agents are refused, as with the policy switch.
	f.request(t, "admin", "POST", "/api/lockdown", `{"paused":true}`, 200)
	if err := checkAgentActive(f.b.GetPolicy(), f.agent); err == nil {
		t.Fatal("agent still active while paused")
	}
}

// Reason text and fix per blocker, run in Node on the served script.
func TestSummary5RulesInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	page := buildDashboardHTML("https://example.org", "", "")
	i, j := strings.Index(page, "/*SUMMARY5-BEGIN*/"), strings.Index(page, "/*SUMMARY5-END*/")
	if i < 0 || j < i {
		t.Fatal("SUMMARY5 block missing")
	}
	script := page[i:j] + `
const cases=[
  {code:"board_paused"},
  {code:"disjoint",groups:[["a"],["c","d"]],more:2},
  {code:"no_session",handle:"b"},
  {code:"topic_excluded",handle:"a"},
  {code:"bound_elsewhere",handle:"a",thread:7},
  {code:"expired",handle:"a",session:{id:"cred_abcdef123456",agent:"a"}},
  {code:"session_paused",handle:"a",session:{id:"cred_abcdef123456",agent:"a"}},
  {code:"budget",handle:"a"},
  {code:"none"},
  {code:"later"}];
console.log(JSON.stringify(cases.map(b=>{const r=SUMMARY5.row(b,"general");return [r.act,r.label,r.text,!!r.warn].join("~");}).concat([SUMMARY5.override(["x","y"]).text,SUMMARY5.override([]).text])));`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := []string{
		"resume~Resume AIs~All AIs are paused board-wide.~false",
		"thread_acl~Set a thread guest list…~Posts in this thread went to different audiences (@a | @c, @d | 2 more), so no AI may read all of them.~true",
		"invite~Invite AI~@b has no active session.~false",
		"topic_acl~Edit topic guest list~@a is not on the #general guest list.~false",
		"invite~Invite AI~@a’s session is limited to thread #7.~false",
		"extend~Extend 24 h~@a’s session expired (session 123456).~false",
		"sessions~Manage sessions~@a’s session is paused (session 123456).~false",
		"sessions~Manage sessions~@a is out of posts.~false",
		"invite~Invite AI~No AI is connected to this board.~false",
		"~~Something else is stopping a summary. Refresh and try again.~false",
		"This thread has its own guest list: @x, @y.",
		"This thread has its own guest list: none.",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The dialog is built from elements, guards its requests and never edits on the owner's behalf.
func TestSummary5PageShape(t *testing.T) {
	page := buildDashboardHTML("https://example.org", "", "")
	i, j := strings.Index(page, "/*SUMMARY5-BEGIN*/"), strings.Index(page, "async function openDigest(")
	if i < 0 || j < i {
		t.Fatal("summary dialog missing")
	}
	ui := page[i:j]
	if strings.Contains(ui, "innerHTML") {
		t.Error("the summary dialog uses innerHTML")
	}
	for _, s := range []string{
		`apiFetch("/api/lockdown",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({paused:false})})`,
		`body:JSON.stringify({id:b.session.id,action:"extend",hours:24,if_expired:true})`,
		"if (btn.disabled) return;",
		"if (s.seq!==seq || !dlg.open || !still()) return;",
		"const still=function(){return s.nav===nav && currentRoom===room && authGen===gen;};",
		"if (!res || res.status>=500) {",
		"else if (dlg.open) recheck();",
		"if (!okp) {toast(\"Could not load the current guest lists. Nothing was changed. Try again.\");summaryReturnFocus();return false;}",
		`if (r && r.status===429 && d && d.code==="AUTH_RATE_LIMITED")`,
		`openACLModal(tid,(policy.thread_acls || {})[String(tid)] || [],SUMMARY5.WARN);`,
		"add(SUMMARY5.override(d.thread_guest_list || []),null);",
		"if (!still() || !(await fresh())) return;\n    openSettingsTabDirect(\"safety\");",
		`if (f) {f.scrollIntoView({block:"center"});f.focus({preventScroll:true});}`,
		"if (!dr.classList.contains(\"open\")) toggleConnectDrawer();",
		"if (!s.away) summaryReturnFocus();",
		`const menu=box && box.querySelector(".post-menu > summary");`,
	} {
		if !strings.Contains(ui, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(ui, "toggleLockdown(") {
		t.Error("Resume must set the state, not toggle it")
	}
	for _, s := range []string{
		"authGen++;summaryClose();",
		"const doneShown=doneRequests.filter(function(r){return !reqOnly || r.assignee===reqOnly;});",
		"if (showDone) doneShown.forEach(function(r){row(r,true);});",
	} {
		if !strings.Contains(page, s) {
			t.Errorf("missing %q", s)
		}
	}
}

// #549: guest-list editors need a fresh read, and a refused save keeps the editor open with an error.
func TestSummary5GuestEditorsShape(t *testing.T) {
	page := buildDashboardHTML("https://example.org", "", "")
	for _, s := range []string{
		"if (!res.ok) return false;",
		"if (!data || !data.policy) return false;",
		"      fbox.appendChild(btn);\n    });\n  }\n  return true;\n}",
		"if (editingACLThreadId !== tid || !document.getElementById(\"acl-modal\").classList.contains(\"open\")) return;",
		"st.textContent = \"Not saved\" + (x && x.error ? \": \" + x.error : \". Check your connection and try again.\");",
		"\"Could not remove \" + a + \" from #\" + t + \". Nothing was changed.\"",
		"s.nav=(s.nav || 0)+1;",
	} {
		if !strings.Contains(page, s) {
			t.Errorf("missing %q", s)
		}
	}
	i := strings.Index(page, "async function saveACLModal()")
	j := strings.Index(page[i:], "closeACLModal();\n  toast(")
	k := strings.Index(page[i:], "if (!res || !res.ok || (x && x.ok === false))")
	if i < 0 || j < 0 || k < 0 || j < k {
		t.Error("saveACLModal closes before it knows the save worked")
	}
}

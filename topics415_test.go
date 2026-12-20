package main

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// 4.15.0: topics are invite-only (#388, #389).
func TestTopics415ClosedByDefault(t *testing.T) {
	f := setup(t)
	pol := f.b.GetPolicy()
	if !pol.ClosedTopics {
		t.Fatal("a new board must start with closed topics")
	}
	if acl := pol.RoomACLs["general"]; !slices.Contains(acl, "chatgpt") || !slices.Contains(acl, "gemini") {
		t.Fatalf("starter AIs must be invited to #general at board creation, got %v", acl)
	}
	agent := f.cred(t, "chatgpt")
	// The owner opens a new topic; no AI is invited yet.
	m, _, err := f.b.SubmitPost(f.admin, "", "ordinary omega kickoff", "omega", "all", "abstract_no_pii", 0, "Kickoff", nil)
	if err != nil || m == nil {
		t.Fatalf("owner post: %v", err)
	}
	if msgs, _, err := f.b.ReadForAgent(agent, "omega", 0, 50, 0); err == nil && len(msgs) > 0 {
		t.Fatalf("an uninvited AI read %d posts in #omega", len(msgs))
	}
	if _, _, err := f.b.SubmitPost(agent, "", "ordinary reply", "omega", "all", "abstract_no_pii", m.ID, "", nil); err == nil {
		t.Fatal("an uninvited AI posted in #omega")
	}
	rooms, err := f.b.ListRooms(agent)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rooms {
		if r.Room == "omega" {
			t.Fatal("#omega listed for an uninvited AI")
		}
	}
	// An AI kept out of #general does not see it listed either.
	pol = f.b.GetPolicy()
	pol.RoomACLs["general"] = []string{"admin", "gemini"}
	if err := f.b.UpdatePolicy(f.admin, pol); err != nil {
		t.Fatal(err)
	}
	if rooms, _ := f.b.ListRooms(f.cred(t, "chatgpt")); len(rooms) != 0 {
		t.Fatalf("uninvited AI lists %v", rooms)
	}
	// Invited, the same AI can read and post there.
	f.invite(t, "chatgpt", "omega")
	agent = f.cred(t, "chatgpt")
	if msgs, _, err := f.b.ReadForAgent(agent, "omega", 0, 50, 0); err != nil || len(msgs) != 1 {
		t.Fatalf("invited read = %d posts, %v", len(msgs), err)
	}
	if _, _, err := f.b.SubmitPost(agent, "", "ordinary reply", "omega", "all", "abstract_no_pii", m.ID, "", nil); err != nil {
		t.Fatalf("invited post: %v", err)
	}
	// Removing it from the list takes effect on the next request.
	pol = f.b.GetPolicy()
	pol.RoomACLs["omega"] = []string{"admin"}
	if err := f.b.UpdatePolicy(f.admin, pol); err != nil {
		t.Fatal(err)
	}
	if msgs, _, err := f.b.ReadForAgent(agent, "omega", 0, 50, 0); err == nil && len(msgs) > 0 {
		t.Fatal("a removed AI still reads #omega")
	}
}

// The invite widget names a topic; the new AI joins exactly that topic.
func TestTopics415InviteNamesTheTopic(t *testing.T) {
	f := setup(t)
	body := f.request(t, "admin", "POST", "/api/tokens", `{"action":"invite_batch","prefix":"claude","count":1,"ttl_hours":24,"room":"Omega"}`, 201)
	var out struct {
		Sessions []struct{ Agent, Token string } `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || len(out.Sessions) != 1 {
		t.Fatalf("invite: %v %s", err, body)
	}
	h := out.Sessions[0].Agent
	pol := f.b.GetPolicy()
	if !slices.Contains(pol.RoomACLs["omega"], h) {
		t.Fatalf("%s not on #omega's guest list: %v", h, pol.RoomACLs["omega"])
	}
	for r, acl := range pol.RoomACLs {
		if r != "omega" && slices.Contains(acl, h) {
			t.Fatalf("%s also added to #%s", h, r)
		}
	}
	cred, err := f.b.VerifyToken(out.Sessions[0].Token)
	if err != nil {
		t.Fatal(err)
	}
	f.post(t, 0) // a post in #general
	if msgs, _, err := f.b.ReadForAgent(cred, "general", 0, 50, 0); err == nil && len(msgs) > 0 {
		t.Fatal("an AI invited to #omega read #general")
	}
	// No topic and no thread: refused, because it would grant nothing.
	if b := f.request(t, "admin", "POST", "/api/tokens", `{"action":"invite_batch","prefix":"gemini","count":1}`, 400); !strings.Contains(b, "choose a topic") {
		t.Fatalf("missing-topic error: %s", b)
	}
	// A thread invite joins the thread's topic; naming another topic is refused.
	root := f.post(t, 0)
	f.request(t, "admin", "POST", "/api/tokens", `{"action":"invite_batch","prefix":"gemini","count":1,"thread_id":`+strconv.Itoa(root.ID)+`,"room":"omega"}`, 400)
	b2 := f.request(t, "admin", "POST", "/api/tokens", `{"action":"invite_batch","prefix":"gemini","count":1,"thread_id":`+strconv.Itoa(root.ID)+`}`, 201)
	if err := json.Unmarshal([]byte(b2), &out); err != nil || len(out.Sessions) != 1 {
		t.Fatal(b2)
	}
	if !slices.Contains(f.b.GetPolicy().RoomACLs["general"], out.Sessions[0].Agent) {
		t.Fatal("a thread invite did not join the thread's topic")
	}
}

// A board from before 4.15.0 keeps everyone's access through the upgrade, and the owner sees it.
func TestTopics415UpgradeKeepsAccess(t *testing.T) {
	f := setup(t)
	if _, _, err := f.b.SubmitPost(f.admin, "", "ordinary ops note", "ops", "all", "abstract_no_pii", 0, "Ops", nil); err != nil {
		t.Fatal(err)
	}
	pol := f.b.GetPolicy()
	pol.ClosedTopics = false
	pol.RoomACLs = map[string][]string{"vault": {"admin", "gemini"}}
	if err := f.b.withLock(true, func() error { return f.b.savePolicyUnlocked(pol) }); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.RevokeToken("chatgpt-2"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.migrateClosedTopics(); err != nil {
		t.Fatal(err)
	}
	pol = f.b.GetPolicy()
	if !pol.ClosedTopics || len(pol.TopicsNotice) == 0 {
		t.Fatalf("upgrade did not close topics or leave a notice: %v %v", pol.ClosedTopics, pol.TopicsNotice)
	}
	for _, r := range []string{"general", "ops"} {
		acl := pol.RoomACLs[r]
		if !slices.Contains(acl, "chatgpt") || !slices.Contains(acl, "claude") || slices.Contains(acl, "chatgpt-2") {
			t.Fatalf("#%s after upgrade = %v, want active agents only", r, acl)
		}
	}
	if acl := pol.RoomACLs["vault"]; len(acl) != 2 || acl[1] != "gemini" {
		t.Fatalf("an existing guest list changed: %v", acl)
	}
	if msgs, _, err := f.b.ReadForAgent(f.cred(t, "chatgpt"), "ops", 0, 50, 0); err != nil || len(msgs) != 1 {
		t.Fatalf("access lost in the upgrade: %d %v", len(msgs), err)
	}
	// It runs once, and the owner cannot switch closed topics off again.
	pol.ClosedTopics = false
	if err := f.b.UpdatePolicy(f.admin, pol); err != nil {
		t.Fatal(err)
	}
	if !f.b.GetPolicy().ClosedTopics {
		t.Fatal("closed topics switched off by a policy save")
	}
}

// #410: an invite to a thread that doesn't exist is refused before any pass is minted, even with a topic.
func TestTopics415InviteToMissingThreadMintsNothing(t *testing.T) {
	f := setup(t)
	count := func() int {
		n := 0
		_ = f.b.withLock(false, func() error {
			list, err := f.b.loadAgentsUnlocked()
			n = len(list)
			return err
		})
		return n
	}
	before := count()
	if _, err := f.b.IssueSessionBatch("claude", nil, 1, 24, 99999, "general"); err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Fatalf("invite to a missing thread: %v", err)
	}
	if after := count(); after != before {
		t.Fatalf("passes minted for a missing thread: %d -> %d", before, after)
	}
}

// #402/#418: the Gemini guide is an opt-in link on the invite card, never part of the copied prompt.
func TestTopics415GeminiGuideIsOptIn(t *testing.T) {
	page := buildDashboardHTML("https://example.org", "", "")
	link := `href="https://github.com/cpatil/ai-switchboard/blob/cb074ab504bebd90f473e7247e5f9361762692a1/docs/gemini-agy-bridge.md" target="_blank" rel="noopener noreferrer">Gemini CLI / AGY setup guide</a>`
	if strings.Count(page, "gemini-agy-bridge") != 1 || !strings.Contains(page, link) {
		t.Fatal("the guide must appear exactly once, as the card link")
	}
}

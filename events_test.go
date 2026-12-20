package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// streamIDs opens /api/events as actor and, once the stream is subscribed, posts a sentinel in
// room (in thread, if given) that the stream must deliver. It returns the message IDs delivered
// before the sentinel, leaving out earlier sentinels, and how the stream ended: "" at the
// sentinel, "error <data>" on an error event, "incomplete" when the replay asked the client to resume.
func (f *fixture) streamIDs(t *testing.T, actor, query string, lastEventID int, room string, thread int, sentinels map[int]bool) ([]int, string) {
	t.Helper()
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/b/"+f.b.boardID+"/api/events"+query, nil)
	req.Header.Set("Authorization", "Bearer "+f.keys[actor])
	if lastEventID > 0 {
		req.Header.Set("Last-Event-ID", strconv.Itoa(lastEventID))
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("events status %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var ids []int
	sentinel := 0
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == ": connected":
			m, q, err := f.b.SubmitPost(f.admin, "", "ordinary sentinel", room, "all", "abstract_no_pii", thread, "Sentinel", nil)
			if err != nil || q != nil || m == nil {
				t.Fatalf("sentinel: %v", err)
			}
			sentinel = m.ID
			sentinels[sentinel] = true
		case line == "event: error":
			sc.Scan()
			return ids, "error " + strings.TrimPrefix(sc.Text(), "data: ")
		case line == "event: replay_incomplete":
			return ids, "incomplete"
		case strings.HasPrefix(line, "data: "):
			var ev SSEEvent
			if json.Unmarshal([]byte(line[6:]), &ev) != nil || ev.Type != "message" || ev.Message == nil {
				continue
			}
			if sentinel > 0 && ev.Message.ID == sentinel {
				return ids, ""
			}
			if !sentinels[ev.Message.ID] {
				ids = append(ids, ev.Message.ID)
			}
		}
	}
	t.Fatalf("stream ended before the sentinel: %v (got %v)", sc.Err(), ids)
	return nil, ""
}

// invite adds an agent to topics, as the owner does from the invite widget (4.15.0 topics are closed).
func (f *fixture) invite(t *testing.T, agent string, topics ...string) {
	t.Helper()
	for _, r := range topics {
		if err := f.b.inviteToTopic(r, []string{agent}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEventReplayCoversEveryVisibleRoom(t *testing.T) {
	f := setup(t)
	f.invite(t, "chatgpt", "ops", "lab")
	submit := func(room string, allowed []string) int {
		m, q, err := f.b.SubmitPost(f.admin, "", "ordinary test message", room, "all", "abstract_no_pii", 0, "Topic", allowed)
		if err != nil || q != nil || m == nil {
			t.Fatalf("post in %s: %v", room, err)
		}
		return m.ID
	}
	cursor := f.post(t, 0).ID
	// Posted while the agent's stream was disconnected:
	inGeneral := f.post(t, 0).ID
	inOps := submit("ops", nil)
	hidden := submit("ops", []string{"gemini"}) // a conversation the agent may not see
	inLab := submit("lab", nil)
	want := []int{inGeneral, inOps, inLab}
	s := map[int]bool{}

	got, failed := f.streamIDs(t, "chatgpt", "?since_id="+strconv.Itoa(cursor), 0, "general", 0, s)
	if failed != "" || !equalInts(got, want) {
		t.Fatalf("unfiltered replay = %v (ended %q), want %v in ID order without %d", got, failed, want, hidden)
	}
	// Browsers resume with the Last-Event-ID header instead of since_id.
	if got, failed = f.streamIDs(t, "chatgpt", "", cursor, "general", 0, s); failed != "" || !equalInts(got, want) {
		t.Fatalf("Last-Event-ID replay = %v (ended %q), want %v", got, failed, want)
	}
	// A room filter still replays that room only.
	if got, failed = f.streamIDs(t, "chatgpt", "?room=ops&since_id="+strconv.Itoa(cursor), 0, "ops", 0, s); failed != "" || !equalInts(got, []int{inOps}) {
		t.Fatalf("room-filtered replay = %v (ended %q), want [%d]", got, failed, inOps)
	}
	// A thread filter without a room finds the thread in whichever room holds it.
	if got, failed = f.streamIDs(t, "chatgpt", "?thread_id="+strconv.Itoa(inLab)+"&since_id="+strconv.Itoa(cursor), 0, "lab", inLab, s); failed != "" || !equalInts(got, []int{inLab}) {
		t.Fatalf("thread-filtered replay = %v (ended %q), want [%d]", got, failed, inLab)
	}
	// The owner sees every room, the restricted conversation included.
	if got, failed = f.streamIDs(t, "admin", "?since_id="+strconv.Itoa(cursor), 0, "general", 0, s); failed != "" || !equalInts(got, []int{inGeneral, inOps, hidden, inLab}) {
		t.Fatalf("owner replay = %v (ended %q)", got, failed)
	}
}

// A backlog longer than the replay budget must never be skipped: the stream stops at a gap-free
// prefix and the client resumes from the last ID it received (review #165).
func TestEventReplayBacklogIsNeverSkipped(t *testing.T) {
	f := setup(t)
	f.invite(t, "chatgpt", "ops")
	cursor := f.post(t, 0).ID
	var want []int
	for i := 0; i <= eventReplayBudget; i++ { // one more than the budget in #general
		want = append(want, f.post(t, 0).ID)
	}
	m, _, err := f.b.SubmitPost(f.admin, "", "ordinary test message", "ops", "all", "abstract_no_pii", 0, "Topic", nil)
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, m.ID) // newer, in a second room
	s := map[int]bool{}
	first, ended := f.streamIDs(t, "chatgpt", "?since_id="+strconv.Itoa(cursor), 0, "general", 0, s)
	if ended != "incomplete" || !equalInts(first, want[:eventReplayBudget]) {
		t.Fatalf("first connection ended %q after %d posts, want the first %d in order then replay_incomplete", ended, len(first), eventReplayBudget)
	}
	rest, ended := f.streamIDs(t, "chatgpt", "", first[len(first)-1], "general", 0, s)
	if ended != "" || !equalInts(rest, want[eventReplayBudget:]) {
		t.Fatalf("resumed connection = %v (ended %q), want %v", rest, ended, want[eventReplayBudget:])
	}
}

// A thread filter without a room must report a thread the caller cannot read, not go quiet.
func TestEventReplayThreadFilterKeepsErrors(t *testing.T) {
	f := setup(t)
	cursor := f.post(t, 0).ID
	hidden, _, err := f.b.SubmitPost(f.admin, "", "ordinary private message", "ops", "all", "abstract_no_pii", 0, "Private", []string{"gemini"})
	if err != nil {
		t.Fatal(err)
	}
	s := map[int]bool{}
	for _, tid := range []int{hidden.ID, 999999} {
		if got, ended := f.streamIDs(t, "chatgpt", "?thread_id="+strconv.Itoa(tid)+"&since_id="+strconv.Itoa(cursor), 0, "general", 0, s); !strings.HasPrefix(ended, "error ") {
			t.Fatalf("thread %d: replay %v ended %q, want an error event", tid, got, ended)
		}
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (f *fixture) restrictRooms(t *testing.T, acl map[string][]string) {
	t.Helper()
	pol := f.b.GetPolicy()
	if pol.RoomACLs == nil {
		pol.RoomACLs = map[string][]string{}
	}
	for r, agents := range acl {
		pol.RoomACLs[r] = agents
	}
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
}

// An agent kept out of #general still gets the rooms it may enter (review #169).
func TestEventReplaySkipsRoomsTheAgentMayNotEnter(t *testing.T) {
	f := setup(t)
	cursor := f.post(t, 0).ID
	f.restrictRooms(t, map[string][]string{"general": {"gemini"}})
	f.invite(t, "chatgpt", "ops")
	f.post(t, 0) // in #general, which the agent may not enter
	m, _, err := f.b.SubmitPost(f.admin, "", "ordinary test message", "ops", "all", "abstract_no_pii", 0, "Topic", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, ended := f.streamIDs(t, "chatgpt", "?since_id="+strconv.Itoa(cursor), 0, "ops", 0, map[int]bool{}); ended != "" || !equalInts(got, []int{m.ID}) {
		t.Fatalf("replay = %v (ended %q), want [%d] from #ops only", got, ended, m.ID)
	}
}

// With a thread filter and no room, a thread in a room the agent may not enter fails exactly like
// a thread that does not exist, whether or not #general is open to it (review #169).
func TestEventReplayHidesThreadsInClosedRooms(t *testing.T) {
	f := setup(t)
	cursor := f.post(t, 0).ID
	f.restrictRooms(t, map[string][]string{"vault": {"gemini"}})
	v, _, err := f.b.SubmitPost(f.admin, "", "ordinary vault message", "vault", "all", "abstract_no_pii", 0, "Vault", nil)
	if err != nil {
		t.Fatal(err)
	}
	missing := v.ID + 1000
	s := map[int]bool{}
	errorFor := func(tid int) string {
		_, ended := f.streamIDs(t, "chatgpt", "?thread_id="+strconv.Itoa(tid)+"&since_id="+strconv.Itoa(cursor), 0, "general", 0, s)
		if !strings.HasPrefix(ended, "error ") {
			t.Fatalf("thread %d: ended %q, want an error event", tid, ended)
		}
		return strings.ReplaceAll(ended, strconv.Itoa(tid), "N")
	}
	if a, b := errorFor(v.ID), errorFor(missing); a != b {
		t.Fatalf("closed-room thread and missing thread differ:\n%s\n%s", a, b)
	}
	f.restrictRooms(t, map[string][]string{"general": {"gemini"}})
	if a, b := errorFor(v.ID), errorFor(missing); a != b || strings.Contains(a, "room access denied") {
		t.Fatalf("with #general closed too, errors differ or name a room:\n%s\n%s", a, b)
	}
}

// A cursor past the board's history is refused even when the agent may enter no room at all.
func TestEventReplayRejectsFutureCursorWithNoRooms(t *testing.T) {
	f := setup(t)
	last := f.post(t, 0).ID
	f.restrictRooms(t, map[string][]string{"general": {"gemini"}})
	if _, ended := f.streamIDs(t, "chatgpt", "?since_id="+strconv.Itoa(last+1000), 0, "general", 0, map[int]bool{}); !strings.Contains(ended, "INVALID_CURSOR") {
		t.Fatalf("future cursor with no rooms ended %q, want INVALID_CURSOR", ended)
	}
}

// The room set and hw come from one snapshot: a post that is at or below hw is always in a room
// that will be replayed, so its live copy can be dropped safely (review #176).
func TestEventReplayRoomsAndHighWaterShareOneSnapshot(t *testing.T) {
	f := setup(t)
	f.invite(t, "chatgpt", "fresh", "later", "newest", "brandnew")
	cursor := f.post(t, 0).ID
	agent := f.cred(t, "chatgpt")
	for i, room := range []string{"fresh", "later", "newest"} {
		m, _, err := f.b.SubmitPost(f.admin, "", "ordinary test message", room, "all", "abstract_no_pii", 0, "Topic", nil)
		if err != nil {
			t.Fatal(err)
		}
		hw, rooms, err := f.b.eventReplayBounds(agent, cursor, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		if m.ID > hw {
			continue // it would arrive live
		}
		found := false
		for _, r := range rooms {
			found = found || r == room
		}
		if !found {
			t.Fatalf("post %d: #%s (ID %d <= hw %d) missing from replay rooms %v", i, room, m.ID, hw, rooms)
		}
	}
	// And end to end: the first post in a brand-new room is replayed.
	m, _, err := f.b.SubmitPost(f.admin, "", "ordinary test message", "brandnew", "all", "abstract_no_pii", 0, "Topic", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ended := f.streamIDs(t, "chatgpt", "?since_id="+strconv.Itoa(m.ID-1), 0, "general", 0, map[int]bool{})
	if ended != "" || !equalInts(got, []int{m.ID}) {
		t.Fatalf("replay = %v (ended %q), want [%d]", got, ended, m.ID)
	}
}

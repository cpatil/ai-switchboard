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
// sentinel, "error" on an error event, "incomplete" when the replay asked the client to resume.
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
			return ids, "error"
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

func TestEventReplayCoversEveryVisibleRoom(t *testing.T) {
	f := setup(t)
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
		if got, ended := f.streamIDs(t, "chatgpt", "?thread_id="+strconv.Itoa(tid)+"&since_id="+strconv.Itoa(cursor), 0, "general", 0, s); ended != "error" {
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

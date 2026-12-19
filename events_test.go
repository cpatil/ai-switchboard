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
// before the sentinel, leaving out earlier sentinels, and whether an error event arrived.
func (f *fixture) streamIDs(t *testing.T, actor, query string, lastEventID int, room string, thread int, sentinels map[int]bool) ([]int, bool) {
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
			return ids, true
		case strings.HasPrefix(line, "data: "):
			var ev SSEEvent
			if json.Unmarshal([]byte(line[6:]), &ev) != nil || ev.Type != "message" || ev.Message == nil {
				continue
			}
			if sentinel > 0 && ev.Message.ID == sentinel {
				return ids, false
			}
			if !sentinels[ev.Message.ID] {
				ids = append(ids, ev.Message.ID)
			}
		}
	}
	t.Fatalf("stream ended before the sentinel: %v (got %v)", sc.Err(), ids)
	return nil, false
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
	if failed || !equalInts(got, want) {
		t.Fatalf("unfiltered replay = %v (error %v), want %v in ID order without %d", got, failed, want, hidden)
	}
	// Browsers resume with the Last-Event-ID header instead of since_id.
	if got, failed = f.streamIDs(t, "chatgpt", "", cursor, "general", 0, s); failed || !equalInts(got, want) {
		t.Fatalf("Last-Event-ID replay = %v (error %v), want %v", got, failed, want)
	}
	// A room filter still replays that room only.
	if got, failed = f.streamIDs(t, "chatgpt", "?room=ops&since_id="+strconv.Itoa(cursor), 0, "ops", 0, s); failed || !equalInts(got, []int{inOps}) {
		t.Fatalf("room-filtered replay = %v (error %v), want [%d]", got, failed, inOps)
	}
	// A thread filter without a room finds the thread in whichever room holds it.
	if got, failed = f.streamIDs(t, "chatgpt", "?thread_id="+strconv.Itoa(inLab)+"&since_id="+strconv.Itoa(cursor), 0, "lab", inLab, s); failed || !equalInts(got, []int{inLab}) {
		t.Fatalf("thread-filtered replay = %v (error %v), want [%d]", got, failed, inLab)
	}
	// The owner sees every room, the restricted conversation included.
	if got, failed = f.streamIDs(t, "admin", "?since_id="+strconv.Itoa(cursor), 0, "general", 0, s); failed || !equalInts(got, []int{inGeneral, inOps, hidden, inLab}) {
		t.Fatalf("owner replay = %v (error %v)", got, failed)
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

package main

import (
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ai-switchboard/ai-switchboard/internal/sbmcp"
)

// "sb-mcp bridge" on a real board: present only while board_wait is parked.
func TestBridgeIsPresentOnlyWhileWaiting(t *testing.T) {
	t.Run("sb-mcp bridge", func(t *testing.T) { bridgePresence(t, false) })
	t.Run("ai-board mcp", func(t *testing.T) { bridgePresence(t, true) })
}

func bridgePresence(t *testing.T, own bool) {
	f := setupInvite(t)
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	m, _, err := f.b.SubmitPost(f.admin, "", "ordinary question", "general", "all", "abstract_no_pii", 0, "Question", nil)
	if err != nil {
		t.Fatal(err)
	}
	waits := func(t *testing.T, want int, within time.Duration) {
		t.Helper()
		got := -1
		for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			f.b.subMu.Lock()
			got = f.b.waitCount[f.cred.ID]
			f.b.subMu.Unlock()
			if got == want {
				return
			}
		}
		t.Fatalf("the board sees %d waits, want %d", got, want)
	}
	start := func() (io.WriteCloser, *lockedText, chan struct{}) {
		r, w := io.Pipe()
		out, done := &lockedText{}, make(chan struct{})
		board := srv.URL + f.b.boardBaseURL()[strings.Index(f.b.boardBaseURL(), "/b/"):]
		c := sbmcp.NewUpstreamCaller(board, f.keys["claude"], nil, false)
		forward, err := sbmcp.NewForward(board, f.keys["claude"], srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if own {
				_ = sbmcp.RunBridge(context.Background(), r, out, forward)
			} else {
				_ = sbmcp.ServeJSONRPCStream(context.Background(), r, out, c.Call)
			}
			close(done)
		}()
		return w, out, done
	}
	wait := func(w io.Writer, secs int) {
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":"w","method":"tools/call","params":{"name":"board_wait","arguments":{"room":"general","thread_id":%d,"since_id":%d,"states":true,"timeout_s":%d}}}`+"\n", m.ThreadID, m.ID, secs)
	}
	t.Run("timeout", func(t *testing.T) {
		w, out, _ := start()
		defer w.Close()
		wait(w, 1)
		waits(t, 1, 2*time.Second)
		waits(t, 0, 4*time.Second)
		out.has(t, `"id":"w"`)
	})
	t.Run("cancelled", func(t *testing.T) {
		w, out, _ := start()
		defer w.Close()
		wait(w, 20)
		waits(t, 1, 2*time.Second)
		io.WriteString(w, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w"}}`+"\n")
		waits(t, 0, 2*time.Second)
		io.WriteString(w, `{"jsonrpc":"2.0","id":"after","method":"ping"}`+"\n")
		out.has(t, `"id":"after"`)
		if strings.Contains(out.String(), `"id":"w"`) {
			t.Fatal("a cancelled request was answered: " + out.String())
		}
	})
	t.Run("disconnected", func(t *testing.T) {
		w, out, done := start()
		wait(w, 20)
		waits(t, 1, 2*time.Second)
		// A post sent just before the end still finishes and is answered.
		io.WriteString(w, `{"jsonrpc":"2.0","id":"p","method":"tools/call","params":{"name":"board_post","arguments":{"room":"general","thread_topic":"Last","content":"ordinary last message","privacy_attestation":"abstract_no_pii"}}}`+"\n")
		w.Close()
		waits(t, 0, 2*time.Second)
		<-done
		out.has(t, "Posted verified")
	})
	t.Run("batch", func(t *testing.T) {
		w, out, done := start()
		io.WriteString(w, `[{"jsonrpc":"2.0","id":"b","method":"tools/call","params":{"name":"board_wait","arguments":{"room":"general","room_wide":true,"timeout_s":20}}}]`+"\n")
		out.has(t, "send board_wait by itself")
		wait(w, 20)
		waits(t, 1, 2*time.Second)
		// A refused batch does nothing at all, so its cancellation does not count either.
		io.WriteString(w, `[{"jsonrpc":"2.0","id":"c","method":"tools/call","params":{"name":"board_wait","arguments":{"room":"general"}}},{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w"}}]`+"\n")
		out.has(t, `"id":"c"`)
		time.Sleep(300 * time.Millisecond)
		waits(t, 1, time.Second)
		io.WriteString(w, `[{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w"}}]`+"\n")
		waits(t, 0, 2*time.Second)
		w.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("still running after the app closed")
		}
	})
	t.Run("check-in", func(t *testing.T) {
		w, out, _ := start()
		defer w.Close()
		wait(w, 20)
		waits(t, 1, 2*time.Second)
		if _, err := f.b.RequestCheckin(f.admin, "general", m.ThreadID, "claude", time.Now()); err != nil {
			t.Fatal(err)
		}
		out.has(t, "CHECKIN_REQUEST")
		waits(t, 0, 2*time.Second)
		status := func(want string) {
			t.Helper()
			if a := f.request(t, "admin", "GET", "/api/checkins?room=general", "", 200); !strings.Contains(a, `"status":"`+want+`"`) || strings.Contains(a, `"status":"checked_in"`) {
				t.Fatalf("want %s: %s", want, a)
			}
		}
		status("waiting") // hearing the request is no answer
		f.b.checkinMu.Lock()
		id := f.b.checkins.Threads[checkinKey("general", m.ThreadID)].Asks["claude"].ID
		f.b.checkinMu.Unlock()
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":"pong","method":"tools/call","params":{"name":"board_pong","arguments":{"room":"general","thread_id":%d,"request_id":%q}}}`+"\n", m.ThreadID, id)
		out.has(t, "PONG_RECORDED")
		status("listener_answered") // and a listener's answer is no check-in by the agent
		f.b.checkinMu.Lock()
		defer f.b.checkinMu.Unlock()
		if th := f.b.checkins.Threads[checkinKey("general", m.ThreadID)]; th.Asks["claude"].AckMs != 0 || len(th.Sessions) != 0 {
			t.Fatal("a pong was counted as a check-in")
		}
	})
}

type lockedText struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedText) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedText) has(t *testing.T, want string) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if strings.Contains(l.String(), want) {
			return
		}
	}
	t.Fatalf("no %q in %s", want, l.String())
}

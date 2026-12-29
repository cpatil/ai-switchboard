package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type bridgeAnswer struct {
	ID     json.RawMessage
	Result struct {
		Content []struct{ Text string }
		IsError bool
	}
	Error *struct{ Message string }
}

func (f *fixture) bridge(t *testing.T, base, pass string) (send func(string), next func() bridgeAnswer, finish func() error) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := runRemoteMCPBridge(inR, outW, base, pass)
		_ = outW.Close()
		done <- err
	}()
	lines := make(chan string, 8)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(outR)
		sc.Buffer(nil, 4<<20)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	t.Cleanup(func() { _ = inW.Close(); _ = outR.Close() })
	return func(s string) { _, _ = io.WriteString(inW, s+"\n") },
		func() bridgeAnswer {
			t.Helper()
			var a bridgeAnswer
			select {
			case l := <-lines:
				if err := json.Unmarshal([]byte(l), &a); err != nil {
					t.Fatalf("%v in %q", err, l)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("no answer in 10 s")
			}
			return a
		},
		func() error { _ = inW.Close(); return <-done }
}

// A waiting call must not hold up a post, and the post must then end the wait.
func TestMCPBridgePostsWhileWaiting(t *testing.T) {
	f := setup(t)
	head := f.post(t, 0)
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	send, next, finish := f.bridge(t, srv.URL+"/b/"+f.b.boardID, f.keys["claude"])
	send(`{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if a := next(); string(a.ID) != `"init"` || a.Error != nil {
		t.Fatalf("initialize: %+v", a)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_wait","arguments":{"thread_id":%d,"since_id":%d,"timeout_s":20}}}`, head.ThreadID, head.ID))
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if a := next(); string(a.ID) != "2" || a.Error != nil {
		t.Fatalf("tools/list while waiting: %+v", a)
	}
	f.post(t, head.ThreadID)
	if a := next(); string(a.ID) != "1" || a.Error != nil || a.Result.IsError {
		t.Fatalf("board_wait: %+v", a)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Fatalf("took %v: the wait blocked the other calls", d)
	}
	if err := finish(); err != nil {
		t.Fatal(err)
	}
}

func TestMCPBridgeAnswersWhenTheBoardFails(t *testing.T) {
	f := setup(t)
	srv := httptest.NewServer(f.h)
	base := srv.URL + "/b/" + f.b.boardID
	send, next, _ := f.bridge(t, base, "ab_wrong")
	for i := 1; i <= 3; i++ {
		send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list"}`, i))
		a := next()
		if string(a.ID) != fmt.Sprint(i) || a.Error == nil || !strings.Contains(a.Error.Message, "HTTP 401") {
			t.Fatalf("wrong pass: %+v", a)
		}
	}
	srv.Close()
	send, next, _ = f.bridge(t, base, f.keys["claude"])
	send(`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)
	if a := next(); string(a.ID) != "9" || a.Error == nil || !strings.Contains(a.Error.Message, "Nothing was sent") {
		t.Fatalf("board is down: %+v", a)
	}
}

func TestMCPBridgeRefusesAnUnsafeAddress(t *testing.T) {
	for _, base := range []string{"", "http://board.example/b/1"} {
		if err := runRemoteMCPBridge(strings.NewReader(""), io.Discard, base, "ab_x"); err == nil {
			t.Errorf("accepted %q", base)
		}
	}
}

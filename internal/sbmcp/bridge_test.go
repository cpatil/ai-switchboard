package sbmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// Task 2: type Forward func(ctx context.Context, msg []byte) ([]byte, error)
// func RunBridge(ctx context.Context, in io.Reader, out io.Writer, fwd Forward) error
// Newline-delimited JSON-RPC. Calls run concurrently, at most 32 at once; output lines never interleave. A Forward
// error, an empty answer to a request, or an invalid JSON answer becomes an error reply. At end of input it waits for
// calls in progress, then returns nil. msg must stay valid while Forward runs.
func bridgeLines(t *testing.T, in string, f Forward) []map[string]json.RawMessage {
	t.Helper()
	var out bytes.Buffer
	if err := RunBridge(context.Background(), strings.NewReader(in), &out, f); err != nil {
		t.Fatal(err)
	}
	var got []map[string]json.RawMessage
	sc := bufio.NewScanner(&out)
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("stdout is not JSON-RPC: %q", sc.Text())
		}
		got = append(got, m)
	}
	return got
}

func TestBridgeAnswersEveryRequest(t *testing.T) {
	for name, f := range map[string]Forward{
		"error":   func(context.Context, []byte) ([]byte, error) { return nil, errors.New("HTTP 502") },
		"empty":   func(context.Context, []byte) ([]byte, error) { return nil, nil },
		"invalid": func(context.Context, []byte) ([]byte, error) { return []byte("<html>\nno"), nil },
	} {
		t.Run(name, func(t *testing.T) {
			got := bridgeLines(t, `{"jsonrpc":"2.0","id":1,"method":"a"}`+"\n\n"+`{"jsonrpc":"2.0","method":"note"}`+"\n"+`{"jsonrpc":"2.0","id":2,"method":"b"}`, f)
			ids := map[string]bool{}
			for _, m := range got {
				ids[string(m["id"])] = m["error"] != nil
			}
			if len(got) != 2 || !ids["1"] || !ids["2"] {
				t.Fatalf("want errors for 1 and 2 only, got %v", got)
			}
		})
	}
}

func TestBridgeWaitDoesNotBlockPost(t *testing.T) {
	pr, pw := io.Pipe()
	or, ow := io.Pipe()
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- RunBridge(context.Background(), pr, ow, func(_ context.Context, m []byte) ([]byte, error) {
			if bytes.Contains(m, []byte("board_wait")) {
				<-release
				return []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`), nil
			}
			return []byte(`{"jsonrpc":"2.0","id":2,"result":{}}`), nil
		})
		ow.Close()
	}()
	lines := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(or)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	fmt.Fprintln(pw, `{"jsonrpc":"2.0","id":1,"method":"board_wait"}`)
	fmt.Fprintln(pw, `{"jsonrpc":"2.0","id":2,"method":"board_post"}`)
	select {
	case l := <-lines:
		if !strings.Contains(l, `"id":2`) {
			t.Fatalf("first answer: %s", l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a parked board_wait blocked board_post")
	}
	pw.Close()
	close(release)
	if l := <-lines; !strings.Contains(l, `"id":1`) {
		t.Fatalf("answer in progress was lost at end of input: %q", l)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestBridgeManyConcurrentLinesStayWhole(t *testing.T) {
	var in strings.Builder
	pad := strings.Repeat("x", 100_000)
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&in, `{"jsonrpc":"2.0","id":%d,"method":"m","params":{"p":"%s"}}`+"\n", i, pad[:i*400])
	}
	var mu sync.Mutex
	now, most := 0, 0
	got := bridgeLines(t, in.String(), func(_ context.Context, m []byte) ([]byte, error) {
		mu.Lock()
		now++
		most = max(most, now)
		mu.Unlock()
		time.Sleep(time.Millisecond)
		var q struct{ ID json.RawMessage }
		err := json.Unmarshal(m, &q)
		mu.Lock()
		now--
		mu.Unlock()
		return []byte("{\n\"jsonrpc\":\"2.0\",\"id\":" + string(q.ID) + ",\"result\":{}}"), err
	})
	seen := map[string]bool{}
	for _, m := range got {
		seen[string(m["id"])] = m["result"] != nil
	}
	if len(got) != 200 || len(seen) != 200 {
		t.Fatalf("got %d lines, %d IDs", len(got), len(seen))
	}
	if most < 2 || most > 32 {
		t.Fatalf("%d calls at once, want 2 to 32", most)
	}
}

func TestBridgeNeverAnswersANotification(t *testing.T) {
	in := `{"jsonrpc":"2.0","method":"note"}` + "\n" + `{"jsonrpc":"2.0","id":3,"result":{}}` + "\n"
	got := bridgeLines(t, in, func(context.Context, []byte) ([]byte, error) {
		return []byte(`{"jsonrpc":"2.0","id":null,"result":{}}`), nil
	})
	if len(got) != 0 {
		t.Fatalf("want no output, got %v", got)
	}
}

type closedWriter struct{}

func (closedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// Once the app has closed its end, nobody can receive answers: stop instead of making more calls.
func TestBridgeStopsWhenOutputIsClosed(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	line := `{"jsonrpc":"2.0","id":1,"method":"a"}` + "\n"
	err := RunBridge(context.Background(), strings.NewReader(strings.Repeat(line, 2000)), closedWriter{}, func(context.Context, []byte) ([]byte, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`), nil
	})
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("want the write error, got %v", err)
	}
	if calls > 200 {
		t.Fatalf("made %d calls after the output was closed", calls)
	}
}

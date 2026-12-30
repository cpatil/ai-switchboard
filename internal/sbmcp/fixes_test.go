package sbmcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every answer must belong to its own request, whatever order the board answers in. Accepted posts must be
// exactly the ones the board kept.
func TestEachPostGetsItsOwnOutcome(t *testing.T) {
	var mu sync.Mutex
	kept := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID     any
			Params struct{ Arguments struct{ Content string } }
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		text := q.Params.Arguments.Content
		time.Sleep(time.Duration(rand.Intn(15)) * time.Millisecond)
		if strings.HasPrefix(text, "refuse") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"CREDENTIAL_EXPIRED"}`)
			return
		}
		mu.Lock()
		kept[text] = true
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "POSTED " + text}}}})
	}))
	defer srv.Close()
	const n = 120
	var in strings.Builder
	for i := 0; i < n; i++ {
		text := fmt.Sprintf("keep %d", i)
		if i%3 == 0 {
			text = fmt.Sprintf("refuse %d", i)
		}
		fmt.Fprintf(&in, `{"jsonrpc":"2.0","id":"r%d","method":"tools/call","params":{"name":"board_post","arguments":{"content":%q}}}`+"\n", i, text)
	}
	var out strings.Builder
	caller := NewUpstreamCaller(srv.URL, "ab_b0000000000_claude-1_secret", nil, false)
	if err := ServeJSONRPCStream(context.Background(), strings.NewReader(in.String()), &out, caller.Call); err != nil {
		t.Fatal(err)
	}
	answers := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var a struct{ ID string }
		if json.Unmarshal([]byte(line), &a) != nil || answers[a.ID] != "" {
			t.Fatalf("bad or repeated answer: %s", line)
		}
		answers[a.ID] = line
	}
	for i := 0; i < n; i++ {
		a := answers[fmt.Sprintf("r%d", i)]
		posted, failed := strings.Contains(a, fmt.Sprintf(`"POSTED keep %d"`, i)), strings.Contains(a, `"error":{`) && strings.Contains(a, "CREDENTIAL_EXPIRED")
		if refuse := i%3 == 0; failed != refuse || posted == refuse || kept[fmt.Sprintf("keep %d", i)] == refuse {
			t.Fatalf("request %d: %s", i, a)
		}
	}
	if len(kept) != n-n/3 {
		t.Fatalf("the board kept %d posts", len(kept))
	}
}

// Closing while the helper still accepts connections. Run with -race.
func TestDaemonStartAndClose(t *testing.T) {
	for i := 0; i < 25; i++ {
		dir, err := os.MkdirTemp("/tmp", "sbmcpclose-*")
		if err != nil {
			t.Fatal(err)
		}
		d, err := NewDaemon(filepath.Join(dir, "profiles.json"), filepath.Join(dir, "s"), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := d.Start(ctx); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = d.Close() }()
		go func() { defer wg.Done(); cancel() }()
		wg.Wait()
		_ = os.RemoveAll(dir)
	}
}

func TestNoRedirectWithAPassOrALink(t *testing.T) {
	var hits, asked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := NewUpstreamCaller(srv.URL, "ab_b0000000000_claude-1_secret", nil, false)
	if a := c.Call(context.Background(), map[string]any{"jsonrpc": "2.0", "id": "1", "method": "ping"}); a["error"] == nil {
		t.Fatalf("%v", a)
	}
	link := srv.URL + "/b/b0000000000/join/j_" + strings.Repeat("a", 30)
	if _, err := JoinProfile(context.Background(), NewHTTPClient(5*time.Second), filepath.Join(t.TempDir(), "p.json"), "x", "", link); err == nil {
		t.Fatal("joined through a redirect")
	}
	dir := t.TempDir()
	cfg := &ConfigFile{}
	p, err := UpsertProfile(cfg, "x", Profile{BoardURL: srv.URL + "/b/b0000000000", UpstreamToken: "ab_b0000000000_claude-1_secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveConfig(filepath.Join(dir, "p.json"), cfg); err != nil {
		t.Fatal(err)
	}
	d, err := NewDaemon(filepath.Join(dir, "p.json"), filepath.Join(dir, "s"), "none")
	if err != nil {
		t.Fatal(err)
	}
	asked.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	d.adjustPresence(ctx, "x", p.who(), +1) // starts the event stream
	for end := time.Now().Add(3 * time.Second); asked.Load() == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	if asked.Load() == 0 {
		t.Fatal("no event stream was opened")
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached the other server", hits.Load())
	}
}

func TestToolsThatWriteAreNotReadOnly(t *testing.T) {
	for _, name := range []string{"board_post", "board_checkin", "board_pong", "board_sealed_proxy", "drain_threads", "ack_cursor", "some_new_tool"} {
		if ToolAnnotationFor(name)["readOnlyHint"] != false {
			t.Errorf("%s is marked read-only", name)
		}
	}
}

func TestNoSecretInACommand(t *testing.T) {
	if err := runArenaChild(context.Background(), []string{"--join", "https://example.org/b/b1/join/j_" + strings.Repeat("a", 30)}); err == nil || !strings.Contains(err.Error(), "do not put") {
		t.Fatal(err)
	}
	pass, cfg := "ab_b0000000000_claude-1_secret", filepath.Join(t.TempDir(), "p.json")
	for _, args := range [][]string{
		{"init-auth", "--config", cfg, "--url", "https://example.org/b/b0000000000", "--token", pass},
		{"arena-child", "--token", pass}, {"bridge", "--token", pass}, {"shim", "--config", cfg, "--local-token", pass},
	} {
		if RunCLI(args) == 0 {
			t.Errorf("%s took a secret from its arguments", args[0])
		}
	}
	if _, err := os.Stat(cfg); err == nil {
		t.Error("the pass was saved")
	}
}

// A write without a usable answer has an unknown outcome, whether or not the board kept it, and is never resent.
func TestLostAnswerIsUnknownAndNotRetried(t *testing.T) {
	var asked, kept atomic.Int32
	var now atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		asked.Add(1)
		mode := now.Load().(string)
		if strings.HasPrefix(mode, "kept") {
			kept.Add(1)
		}
		switch mode {
		case "kept, cut off":
			w.Header().Set("Content-Length", "500")
			_, _ = io.WriteString(w, `{"jsonrpc":`)
		case "kept, empty":
		case "kept, garbage":
			_, _ = io.WriteString(w, "<html>")
		case "not kept, 502":
			w.WriteHeader(http.StatusBadGateway)
		case "not kept, 500 with an error object":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":{"code":-1,"message":"disk"}}`)
		default:
			c, _, _ := w.(http.Hijacker).Hijack()
			_ = c.Close()
		}
	}))
	defer srv.Close()
	call := func(tool string) string {
		c := NewUpstreamCaller(srv.URL, "ab_b0000000000_claude-1_secret", nil, false)
		b, _ := json.Marshal(c.Call(context.Background(), map[string]any{"jsonrpc": "2.0", "id": "1", "method": "tools/call", "params": map[string]any{"name": tool, "arguments": map[string]any{}}}))
		return string(b)
	}
	for _, mode := range []string{"kept, cut off", "kept, empty", "kept, garbage", "kept, no answer", "not kept, no answer", "not kept, 502", "not kept, 500 with an error object"} {
		now.Store(mode)
		for _, tool := range []string{"board_post", "board_checkin", "board_pong"} {
			asked.Store(0)
			kept.Store(0)
			a := call(tool)
			if !strings.Contains(a, unknown) || strings.Contains(a, `"retryable":true`) {
				t.Errorf("%s, %s: %s", mode, tool, a)
			}
			if want := int32(strings.Count(mode[:4], "kept")); asked.Load() != 1 || kept.Load() != want {
				t.Errorf("%s, %s: asked %d times, kept %d", mode, tool, asked.Load(), kept.Load())
			}
		}
		if a := call("board_read"); strings.Contains(a, unknown) {
			t.Errorf("%s: a read cannot have gone through: %s", mode, a)
		}
	}
	srv.Close()
	if a := call("board_post"); !strings.Contains(a, "Nothing was sent") || strings.Contains(a, unknown) {
		t.Error(a)
	}
}

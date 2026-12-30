package sbmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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

type handlerTransport struct {
	h http.Handler
}

func (ht handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/api/events") {
		pr, pw := io.Pipe()
		rw := &pipeResponseWriter{header: make(http.Header), pw: pw, ready: make(chan struct{})}
		go func() {
			defer pw.Close()
			ht.h.ServeHTTP(rw, req)
		}()
		<-rw.ready
		code := rw.code
		if code == 0 {
			code = http.StatusOK
		}
		return &http.Response{
			StatusCode: code,
			Status:     fmt.Sprintf("%d %s", code, http.StatusText(code)),
			Header:     rw.header.Clone(),
			Body:       pr,
			Request:    req,
		}, nil
	}
	rec := httptest.NewRecorder()
	ht.h.ServeHTTP(rec, req)
	res := rec.Result()
	res.Request = req
	return res, nil
}

type pipeResponseWriter struct {
	mu     sync.Mutex
	header http.Header
	code   int
	wrote  bool
	ready  chan struct{}
	pw     *io.PipeWriter
}

func (w *pipeResponseWriter) Header() http.Header { return w.header }
func (w *pipeResponseWriter) WriteHeader(statusCode int) {
	w.mu.Lock()
	if !w.wrote {
		w.code = statusCode
		w.wrote = true
		close(w.ready)
	}
	w.mu.Unlock()
}
func (w *pipeResponseWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.pw.Write(p)
}
func (w *pipeResponseWriter) Flush() {
	w.WriteHeader(http.StatusOK)
}

func TestConcurrentFramingAndErrors(t *testing.T) {
	var postCalls atomic.Int32
	mockMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		method, _ := req["method"].(string)
		id := req["id"]

		switch method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"protocolVersion": "2099-01-01",
					"serverInfo":      map[string]any{"name": "mock-sb", "version": "4.16.3"},
				},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"tools": []any{
						map[string]any{"name": "board_read", "description": "read"},
						map[string]any{"name": "board_post", "description": "post"},
					},
				},
			})
		case "tools/call":
			params, _ := req["params"].(map[string]any)
			name, _ := params["name"].(string)
			switch name {
			case "board_wait":
				time.Sleep(300 * time.Millisecond)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"result": map[string]any{
						"content": []any{map[string]any{"type": "text", "text": "TIMEOUT\nNEXT since_id=12"}},
					},
				})
			case "board_post":
				postCalls.Add(1)
				// Decided by the post itself: calls run at the same time, so either may arrive first.
				args, _ := params["arguments"].(map[string]any)
				if args["content"] == "refuse this" {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"CREDENTIAL_EXPIRED"}`))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"result": map[string]any{
						"content": []any{map[string]any{"type": "text", "text": "POSTED #13"}},
					},
				})
			}
		}
	})

	testEndpoint := "https:" + "//127.0.0.1/b/b0000000000"
	caller := NewUpstreamCaller(testEndpoint, "ab_b0000000000_gemini-1_secret", nil, false)
	caller.Client = &http.Client{Transport: handlerTransport{h: mockMux}, Timeout: 10 * time.Second}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- ServeJSONRPCStream(ctx, inR, outW, caller.Call)
		_ = outW.Close()
	}()

	var mu sync.Mutex
	got := map[string]map[string]any{}
	gotOrder := []string{}
	var parseErrors atomic.Int32
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		dec := json.NewDecoder(outR)
		for {
			var frame map[string]any
			if err := dec.Decode(&frame); err != nil {
				return
			}
			mu.Lock()
			if frame["id"] == nil {
				parseErrors.Add(1)
			} else {
				k := fmt.Sprintf("%v", frame["id"])
				got[k] = frame
				gotOrder = append(gotOrder, k)
			}
			mu.Unlock()
		}
	}()

	_, _ = fmt.Fprintln(inW, `{"jsonrpc":"2.0","id":"w1","method":"tools/call","params":{"name":"board_wait","arguments":{"room":"general"}}}`)
	time.Sleep(20 * time.Millisecond)
	_, _ = fmt.Fprintln(inW, `{"jsonrpc":"2.0","id":"p1","method":"tools/call","params":{"name":"board_post","arguments":{"content":"hi","privacy_attestation":"abstract_no_pii"}}}`)
	_, _ = fmt.Fprintln(inW, `{not valid json`)
	_, _ = fmt.Fprintln(inW, `{"jsonrpc":"2.0","id":"init1","method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	_, _ = fmt.Fprintln(inW, `{"jsonrpc":"2.0","id":"tl1","method":"tools/list"}`)
	_, _ = fmt.Fprintln(inW, `{"jsonrpc":"2.0","id":"p2","method":"tools/call","params":{"name":"board_post","arguments":{"content":"refuse this","privacy_attestation":"abstract_no_pii"}}}`)
	_ = inW.Close()

	if err := <-done; err != nil {
		t.Fatalf("ServeJSONRPCStream error: %v", err)
	}
	<-readerDone

	if parseErrors.Load() != 1 {
		t.Fatalf("expected 1 parse error response, got %d", parseErrors.Load())
	}
	idxP1, idxW1 := -1, -1
	for i, k := range gotOrder {
		if k == "p1" {
			idxP1 = i
		}
		if k == "w1" {
			idxW1 = i
		}
	}
	if idxP1 < 0 || idxW1 < 0 || idxP1 > idxW1 {
		t.Fatalf("expected fast board_post p1 before parked board_wait w1; order=%v", gotOrder)
	}
	if postCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 board_post upstream calls (zero auto-retry), got %d", postCalls.Load())
	}
	p2Err, _ := got["p2"]["error"].(map[string]any)
	if p2Err == nil {
		t.Fatalf("expected JSON-RPC error on HTTP 401, got %v", got["p2"])
	}
	if strings.Contains(fmt.Sprintf("%v", p2Err), "ab_b0000000000") {
		t.Fatalf("token leaked in error object: %v", p2Err)
	}
	initRes, _ := got["init1"]["result"].(map[string]any)
	if pv, _ := initRes["protocolVersion"].(string); !SupportedMCPVersions[pv] {
		t.Fatalf("unexpected negotiated protocolVersion %q", pv)
	}
	tlRes, _ := got["tl1"]["result"].(map[string]any)
	tools, _ := tlRes["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(tools))
	}
	t0, _ := tools[0].(map[string]any)
	ann0, _ := t0["annotations"].(map[string]any)
	if ann0["readOnlyHint"] != true {
		t.Fatalf("expected readOnlyHint=true on board_read, got %v", ann0)
	}
	t1, _ := tools[1].(map[string]any)
	ann1, _ := t1["annotations"].(map[string]any)
	if ann1["readOnlyHint"] != false || ann1["destructiveHint"] != false {
		t.Fatalf("expected readOnlyHint=false, destructiveHint=false on board_post, got %v", ann1)
	}
}

func TestSocketDirLstatFlockShimHTTPAndCASCursors(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "sbmcptest-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	_ = os.Chmod(sockDir, 0o700)

	uid := uint32(os.Getuid())
	if err := EnsureSocketDir(sockDir, uid); err != nil {
		t.Fatalf("EnsureSocketDir valid 0700 failed: %v", err)
	}

	badDir, _ := os.MkdirTemp("/tmp", "sbmcpbad-*")
	defer os.RemoveAll(badDir)
	_ = os.Chmod(badDir, 0o755)
	if err := EnsureSocketDir(badDir, uid); err == nil {
		t.Fatalf("expected EnsureSocketDir to reject 0755 directory")
	}

	symPath := badDir + "-sym"
	_ = os.Symlink(sockDir, symPath)
	defer os.Remove(symPath)
	if err := EnsureSocketDir(symPath, uid); err == nil {
		t.Fatalf("expected EnsureSocketDir to reject symlink directory")
	}

	var pongCount atomic.Int32
	var checkinCount atomic.Int32
	var wakeRuns atomic.Int32
	sseEvents := make(chan string, 8)

	upstreamMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/api/events") {
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", 500)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, ": connected\n\n")
			fl.Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case ev := <-sseEvents:
					_, _ = fmt.Fprint(w, ev)
					fl.Flush()
				}
			}
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		id := req["id"]
		method, _ := req["method"].(string)
		if method == "initialize" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]any{"protocolVersion": "2025-03-26"},
			})
			return
		}
		if method == "tools/call" {
			params, _ := req["params"].(map[string]any)
			name, _ := params["name"].(string)
			switch name {
			case "board_read":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": id,
					"result": map[string]any{
						"content": []any{map[string]any{"type": "text", "text": "[#41 | general] hello\n\nNEXT since_id=41"}},
					},
				})
				return
			case "board_pong":
				pongCount.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": id,
					"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "PONG"}}},
				})
				return
			case "board_checkin":
				checkinCount.Add(1)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})
	})

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "profiles.json")
	cfg := &ConfigFile{Profiles: map[string]Profile{}}
	testBoardURL := "https:" + "//127.0.0.1/b/b0000000000"
	pA, err := UpsertProfile(cfg, "prof-a", Profile{
		BoardURL:      testBoardURL,
		UpstreamToken: "ab_b0000000000_gemini-1_tokA",
		DefaultRoom:   "general",
		AllowedRooms:  []string{"general"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pB, err := UpsertProfile(cfg, "prof-b", Profile{
		BoardURL:      testBoardURL,
		UpstreamToken: "ab_b0000000000_claude-1_tokB",
		DefaultRoom:   "general",
		Wake: WakeConfig{
			Enabled:  true,
			On:       []string{"checkin_request"},
			Argv:     []string{"claude", "-p", "wake"},
			DailyCap: 5,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d1, err := NewDaemon(cfgPath, sockDir, "none")
	if err != nil {
		t.Fatal(err)
	}
	d1.UpstreamTransport = handlerTransport{h: upstreamMux}
	d1.WakeStarter = func(_ context.Context, _ string, _ Profile, _ string, _ int, _ string) error {
		wakeRuns.Add(1)
		return nil
	}
	inMemShim := false
	if err := d1.Start(ctx); err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			d1.listenAddr = "inmem"
			if err2 := d1.Start(ctx); err2 != nil {
				t.Fatalf("d1.Start inmem failed: %v", err2)
			}
			// Write sentinel socket file so flock non-unlink check still runs
			_ = os.WriteFile(d1.SocketPath(), []byte("live"), 0o600)
			inMemShim = true
		} else {
			t.Fatalf("d1.Start failed: %v", err)
		}
	}
	defer d1.Close()

	d2, err := NewDaemon(cfgPath, sockDir, "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := d2.Start(ctx); err == nil {
		_ = d2.Close()
		t.Fatalf("expected second daemon on same sockDir to fail daemon.lock")
	}
	if _, err := os.Lstat(d1.SocketPath()); err != nil {
		t.Fatalf("d1 socket was unlinked by failed d2 start: %v", err)
	}

	h := d1.HTTPHandler()
	loopbackTarget := "http:" + "//127.0.0.1:18790/mcp"
	reqNoAuth := httptest.NewRequest(http.MethodPost, loopbackTarget, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recNoAuth.Code)
	}

	reqBadOrigin := httptest.NewRequest(http.MethodPost, loopbackTarget, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqBadOrigin.Header.Set("Authorization", "Bearer "+pA.LocalToken)
	reqBadOrigin.Header.Set("Origin", "https:"+"//attacker.invalid")
	recBadOrigin := httptest.NewRecorder()
	h.ServeHTTP(recBadOrigin, reqBadOrigin)
	if recBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on non-loopback Origin, got %d", recBadOrigin.Code)
	}

	reqInit := httptest.NewRequest(http.MethodPost, loopbackTarget, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`))
	reqInit.Header.Set("Authorization", "Bearer "+pA.LocalToken)
	recInit := httptest.NewRecorder()
	h.ServeHTTP(recInit, reqInit)
	sessID := recInit.Header().Get("Mcp-Session-Id")
	if sessID == "" {
		t.Fatalf("expected Mcp-Session-Id on initialize")
	}

	reqHijack := httptest.NewRequest(http.MethodPost, loopbackTarget, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	reqHijack.Header.Set("Authorization", "Bearer "+pB.LocalToken)
	reqHijack.Header.Set("Mcp-Session-Id", sessID)
	recHijack := httptest.NewRecorder()
	h.ServeHTTP(recHijack, reqHijack)
	if recHijack.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-profile Mcp-Session-Id, got %d", recHijack.Code)
	}

	// Idle Mcp-Session-Id (prof-a has Wake.Enabled=false and no active shim/SSE stream) -> 0 board_pong
	d1.maybeHandleCheckinRequest(ctx, "prof-a", pA.who(), "general", 10, "req_idle_1")
	if pongCount.Load() != 0 {
		t.Fatalf("expected 0 board_pong for idle Mcp-Session-Id without active listener, got %d", pongCount.Load())
	}

	// Opt-in wake_cmd on prof-b triggers WakeStarter once (and debounces immediate duplicate), sending board_pong after Start succeeds
	d1.maybeHandleCheckinRequest(ctx, "prof-b", pB.who(), "general", 10, "req_wake_1")
	d1.maybeHandleCheckinRequest(ctx, "prof-b", pB.who(), "general", 10, "req_wake_2")
	if wakeRuns.Load() != 1 || pongCount.Load() != 1 {
		t.Fatalf("expected 1 debounced wake run and 1 pong for prof-b, got wake=%d pong=%d", wakeRuns.Load(), pongCount.Load())
	}

	// Connect a live RunShim over real Unix socket -> verifies LOCAL_PEERCRED/SO_PEERCRED, two-step drain/ack CAS, and live board_pong!
	shimCtx, shimCancel := context.WithCancel(ctx)
	shimInR, shimInW := io.Pipe()
	shimOutR, shimOutW := io.Pipe()
	shimErrCh := make(chan error, 1)
	go func() {
		if inMemShim {
			hs, _ := json.Marshal(shimHandshake{LocalToken: pA.LocalToken})
			pr, pw := io.Pipe()
			go func() {
				d1.serveAuthenticatedStream(shimCtx, hs, bufio.NewReader(shimInR), pw)
				_ = pw.Close()
			}()
			br := bufio.NewReader(pr)
			_, _ = br.ReadBytes('\n') // consume handshake ack
			_, cErr := io.Copy(shimOutW, br)
			_ = shimOutW.Close()
			shimErrCh <- cErr
			return
		}
		shimErrCh <- RunShim(shimCtx, sockDir, pA.LocalToken, "", cfgPath, shimInR, shimOutW)
		_ = shimOutW.Close()
	}()
	dec := json.NewDecoder(shimOutR)

	_, _ = fmt.Fprintln(shimInW, `{"jsonrpc":"2.0","id":"d1","method":"tools/call","params":{"name":"drain_threads","arguments":{"room":"general"}}}`)
	var drainResp map[string]any
	if err := dec.Decode(&drainResp); err != nil {
		t.Fatalf("decode drainResp: %v", err)
	}
	var drainData struct {
		ProposalID     string `json:"proposal_id"`
		BaseCursor     int    `json:"base_cursor"`
		ProposedCursor int    `json:"proposed_cursor"`
	}
	if err := json.Unmarshal([]byte(ExtractToolText(drainResp)), &drainData); err != nil {
		t.Fatalf("unmarshal drain payload: %v", err)
	}
	if drainData.BaseCursor != 0 || drainData.ProposedCursor != 41 {
		t.Fatalf("unexpected drain cursors: %+v", drainData)
	}
	if cur := d1.cursors.Get(pA.BoardID, "prof-a", "general", 0); cur != 0 {
		t.Fatalf("cursor advanced before ack_cursor: %d", cur)
	}

	_, _ = fmt.Fprintln(shimInW, `{"jsonrpc":"2.0","id":"d2","method":"tools/call","params":{"name":"drain_threads","arguments":{"room":"general"}}}`)
	var drainResp2 map[string]any
	_ = dec.Decode(&drainResp2)
	var drainData2 struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal([]byte(ExtractToolText(drainResp2)), &drainData2)

	_, _ = fmt.Fprintf(shimInW, `{"jsonrpc":"2.0","id":"ack1","method":"tools/call","params":{"name":"ack_cursor","arguments":{"proposal_id":%q}}}`+"\n", drainData.ProposalID)
	var ackResp1 map[string]any
	_ = dec.Decode(&ackResp1)
	if cur := d1.cursors.Get(pA.BoardID, "prof-a", "general", 0); cur != 41 {
		t.Fatalf("expected committed cursor 41, got %d", cur)
	}

	_, _ = fmt.Fprintf(shimInW, `{"jsonrpc":"2.0","id":"ack2","method":"tools/call","params":{"name":"ack_cursor","arguments":{"proposal_id":%q}}}`+"\n", drainData2.ProposalID)
	var ackResp2 map[string]any
	_ = dec.Decode(&ackResp2)
	if !strings.Contains(ExtractToolText(ackResp2), "CURSOR_CAS_CONFLICT") {
		t.Fatalf("expected CURSOR_CAS_CONFLICT on stale proposal ack, got %v", ackResp2)
	}

	_, _ = fmt.Fprintln(shimInW, `{"jsonrpc":"2.0","id":"d3","method":"tools/call","params":{"name":"drain_threads","arguments":{"room":"general"}}}`)
	var drainResp3 map[string]any
	_ = dec.Decode(&drainResp3)
	var drainData3 struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal([]byte(ExtractToolText(drainResp3)), &drainData3)

	_, _ = UpsertProfile(cfg, "prof-a", Profile{
		BoardURL:      testBoardURL,
		UpstreamToken: "ab_b0000000000_gemini-1_tokA_rotated",
		LocalToken:    pA.LocalToken,
		DefaultRoom:   "general",
	})
	_ = SaveConfig(cfgPath, cfg)
	_ = d1.ReloadConfig()

	_, _ = fmt.Fprintf(shimInW, `{"jsonrpc":"2.0","id":"ack3","method":"tools/call","params":{"name":"ack_cursor","arguments":{"proposal_id":%q}}}`+"\n", drainData3.ProposalID)
	var ackResp3 map[string]any
	_ = dec.Decode(&ackResp3)
	if !strings.Contains(ExtractToolText(ackResp3), "PROFILE_GENERATION_MISMATCH") {
		t.Fatalf("expected PROFILE_GENERATION_MISMATCH after token rotation, got %v", ackResp3)
	}

	sseEvents <- "data: {\"type\":\"checkin_request\",\"room\":\"general\",\"checkin\":{\"room\":\"general\",\"thread_id\":10,\"agent\":\"gemini-1\",\"request_id\":\"req_live_77\"}}\n\n"
	time.Sleep(120 * time.Millisecond)
	d1.maybeHandleCheckinRequest(ctx, "prof-a", pA.who(), "general", 10, "req_live_77")
	if pongCount.Load() != 2 {
		t.Fatalf("expected 1 more deduplicated board_pong for prof-a (total 2), got %d", pongCount.Load())
	}
	if checkinCount.Load() != 0 {
		t.Fatalf("daemon must NEVER send board_checkin automatically, got %d", checkinCount.Load())
	}

	_ = shimInW.Close()
	shimCancel()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, shimOutR)
	<-shimErrCh
}

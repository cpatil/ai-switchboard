package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCP4163AnnotationsAndDownloads(t *testing.T) {
	dlDir := t.TempDir()
	t.Setenv("AI_BOARD_DOWNLOADS_DIR", dlDir)
	f := setup(t)

	// 1. Verify tools/list advertises MCP annotations (readOnlyHint=true only on tools that change nothing)
	raw := f.request(t, "claude", "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, 200)
	var resp struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Annotations map[string]any `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(resp.Result.Tools) < 13 {
		t.Fatalf("expected >= 13 tools, got %d", len(resp.Result.Tools))
	}
	byName := map[string]map[string]any{}
	for _, tool := range resp.Result.Tools {
		byName[tool.Name] = tool.Annotations
	}
	for _, ro := range []string{"board_read", "board_context", "board_digest", "board_search", "board_wait", "board_rooms"} {
		ann := byName[ro]
		if ann == nil || ann["readOnlyHint"] != true || ann["destructiveHint"] != false {
			t.Fatalf("tool %s missing readOnlyHint=true/destructiveHint=false: %v", ro, ann)
		}
	}
	for _, name := range []string{"board_post", "board_checkin", "board_pong"} {
		if ann := byName[name]; ann == nil || ann["readOnlyHint"] != false || ann["destructiveHint"] != false {
			t.Fatalf("%s annotations unexpected: %v", name, ann)
		}
	}

	// 2. Verify /dl/sb-mcp-* download route serves allowlisted binaries and rejects traversal/unknown files
	sampleBin := []byte("mock-sbmcp-binary-payload")
	if err := os.WriteFile(filepath.Join(dlDir, "sb-mcp-darwin-arm64"), sampleBin, 0o755); err != nil {
		t.Fatal(err)
	}
	gotDL := f.request(t, "", "GET", "/dl/sb-mcp-darwin-arm64", "", 200)
	if gotDL != string(sampleBin) {
		t.Fatalf("unexpected download payload %q", gotDL)
	}
	_ = f.request(t, "", "GET", "/dl/unknown-binary", "", 404)
	_ = f.request(t, "", "GET", "/dl/../tenants.pq.json", "", 404)

	// 3. Verify + Invite AI drawer includes Streaming MCP Setup (sb-mcp) and /agents.md documents sb-mcp
	page := f.request(t, "admin", "GET", "/", "", 200)
	if !strings.Contains(page, `id="streaming-mcp-box"`) || !strings.Contains(page, "/dl/sb-mcp-darwin-arm64") {
		t.Fatalf("dashboard missing streaming-mcp-box in Invite AI drawer")
	}
	if strings.Contains(page, "s.token") || strings.Contains(page, "sb-mcp init-auth") || !strings.Contains(page, "sb-mcp join --profile") {
		t.Fatal("the page offers a command with a pass in it")
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequest("GET", "/agents.md", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /agents.md got %d", rec.Code)
	}
	guide := rec.Body.String()
	if !strings.Contains(guide, "sb-mcp join") {
		t.Fatalf("/agents.md missing sb-mcp onboarding instructions")
	}
}

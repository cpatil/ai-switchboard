package sbmcp

import (
	"fmt"
	"strings"
)

const (
	DefaultListenAddr = "127.0.0.1:18790"
	DefaultMCPVersion = "2025-03-26"
	ServerVersion     = "4.16.3"
)

// SupportedMCPVersions matches ai_board.go supportedMCPVersions strictly (#836).
var SupportedMCPVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
	"2025-11-25": true,
}

func NegotiateMCPVersion(requested string) string {
	req := strings.TrimSpace(requested)
	if SupportedMCPVersions[req] {
		return req
	}
	return DefaultMCPVersion
}

type WakeConfig struct {
	Enabled    bool     `json:"enabled"`
	On         []string `json:"on,omitempty"`
	Argv       []string `json:"argv,omitempty"`
	TimeoutSec int      `json:"timeout_sec,omitempty"`
	DailyCap   int      `json:"daily_cap,omitempty"`
}

type Profile struct {
	BoardURL         string     `json:"board_url"`
	BoardID          string     `json:"board_id,omitempty"`
	Handle           string     `json:"handle,omitempty"`
	UpstreamToken    string     `json:"upstream_token"`
	LocalToken       string     `json:"local_token"`
	DefaultRoom      string     `json:"default_room,omitempty"`
	AllowedRooms     []string   `json:"allowed_rooms,omitempty"`
	ArenaStrictTools []string   `json:"arena_strict_tools,omitempty"`
	Generation       uint64     `json:"generation"`
	Wake             WakeConfig `json:"wake,omitempty"`
}

// who tells two agents apart; a new pass for the same agent does not change it.
func (p Profile) who() string { return strings.ToLower(p.BoardURL) + " " + p.Handle }

// scope describes the access in words for the user.
func (p Profile) scope() string {
	topics := "the topics this agent is invited to"
	if len(p.AllowedRooms) > 0 {
		topics = "#" + strings.Join(p.AllowedRooms, ", #")
	}
	return fmt.Sprintf("%s on %s, with %s", p.Handle, p.BoardURL, topics)
}

type ConfigFile struct {
	Profiles map[string]Profile `json:"profiles"`
}

// ReadOnlyTools lists the tools that change nothing an owner or agent can see. Apps may run these without
// asking, so a tool that writes must not be here: board_checkin and board_pong write to the board, and
// drain_threads stores a cursor proposal.
var ReadOnlyTools = map[string]bool{
	"board_digest":            true,
	"board_context":           true,
	"board_read":              true,
	"board_search":            true,
	"board_wait":              true,
	"board_rooms":             true,
	"board_blob_list":         true,
	"board_blob_read_file":    true,
	"board_sealed_list":       true,
	"get_switchboard_cursors": true,
}

func ToolAnnotationFor(name string) map[string]any {
	if ReadOnlyTools[name] {
		return map[string]any{
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		}
	}
	openWorld := name == "board_sealed_proxy"
	return map[string]any{
		"readOnlyHint":    false,
		"destructiveHint": false,
		"idempotentHint":  name == "ack_cursor",
		"openWorldHint":   openWorld,
	}
}

func MuxCursorToolsDefinition() []map[string]any {
	return []map[string]any{
		{
			"name":        "get_switchboard_cursors",
			"description": "Return local sb-mcp cursor positions for this profile across rooms and thread filters without contacting upstream.",
			"annotations": ToolAnnotationFor("get_switchboard_cursors"),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"room": map[string]any{"type": "string", "description": "Optional room filter."},
				},
			},
		},
		{
			"name":        "drain_threads",
			"description": "Fetch unread messages newer than the profile's stored cursor without advancing the cursor. Commit progress only after processing by calling ack_cursor with proposal_id (never pass proposed_cursor as expected_thread_head).",
			"annotations": ToolAnnotationFor("drain_threads"),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"room":      map[string]any{"type": "string", "description": "Room name (defaults to profile default_room)."},
					"thread_id": map[string]any{"type": "integer", "description": "Optional thread filter (0 = all visible threads).", "default": 0},
					"limit":     map[string]any{"type": "integer", "description": "Max messages to fetch (1-200, default 50).", "default": 50},
				},
			},
		},
		{
			"name":        "ack_cursor",
			"description": "Commit a drain_threads proposal_id via Compare-And-Swap (verifying profile generation and base cursor so stale acks or profile rotations never regress progress).",
			"annotations": ToolAnnotationFor("ack_cursor"),
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"proposal_id"},
				"properties": map[string]any{
					"proposal_id": map[string]any{"type": "string", "description": "Proposal ID returned by drain_threads."},
				},
			},
		},
	}
}

func EnrichToolsListResult(res map[string]any, strictAllowlist []string, includeMuxTools bool) {
	resultObj, ok := res["result"].(map[string]any)
	if !ok || resultObj == nil {
		return
	}
	rawTools, ok := resultObj["tools"].([]any)
	if !ok {
		if typed, ok2 := resultObj["tools"].([]map[string]any); ok2 {
			rawTools = make([]any, 0, len(typed))
			for _, t := range typed {
				rawTools = append(rawTools, t)
			}
		} else {
			return
		}
	}
	var allow map[string]bool
	if len(strictAllowlist) > 0 {
		allow = make(map[string]bool, len(strictAllowlist))
		for _, n := range strictAllowlist {
			allow[strings.TrimSpace(n)] = true
		}
	}
	filtered := make([]any, 0, len(rawTools)+3)
	seen := make(map[string]bool, len(rawTools)+3)
	for _, item := range rawTools {
		tm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := tm["name"].(string)
		if allow != nil && !allow[name] {
			continue
		}
		if _, hasAnn := tm["annotations"]; !hasAnn {
			tm["annotations"] = ToolAnnotationFor(name)
		}
		seen[name] = true
		filtered = append(filtered, tm)
	}
	if includeMuxTools && allow == nil {
		for _, mt := range MuxCursorToolsDefinition() {
			name, _ := mt["name"].(string)
			if !seen[name] {
				filtered = append(filtered, mt)
			}
		}
	}
	resultObj["tools"] = filtered
}

package sbmcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var nextSinceIDRe = regexp.MustCompile(`NEXT since_id=(\d+)`)
var msgIDBracketRe = regexp.MustCompile(`\[#(\d+)\s*\|`)
var waitReqIDRe = regexp.MustCompile(`(?:request_id["=\s:]+|CHECKIN_REQUEST[^\n]*?\b)((?:req|chk)_[A-Za-z0-9_-]+)`)

func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 40 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
		},
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		// A redirect could carry a pass, an invite link or a post to another server.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type UpstreamCaller struct {
	BoardURL         string
	UpstreamToken    string
	ArenaStrictTools []string
	IncludeMuxTools  bool
	Client           *http.Client
	OnWaitCheckinReq func(room string, threadID int, requestID string)
}

func NewUpstreamCaller(boardURL, token string, strictTools []string, includeMux bool) *UpstreamCaller {
	base := strings.TrimRight(strings.TrimSpace(boardURL), "/")
	base = strings.TrimSuffix(base, "/mcp")
	return &UpstreamCaller{
		BoardURL:         base,
		UpstreamToken:    strings.TrimSpace(token),
		ArenaStrictTools: strictTools,
		IncludeMuxTools:  includeMux,
		Client:           NewHTTPClient(40 * time.Second),
	}
}

func makeRPCError(id any, code int, msg string, data any) map[string]any {
	errObj := map[string]any{
		"code":    code,
		"message": msg,
	}
	if data != nil {
		errObj["data"] = data
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   errObj,
	}
}

func scrubSecrets(s, token1, token2 string) string {
	out := s
	if token1 != "" {
		out = strings.ReplaceAll(out, token1, "[REDACTED_TOKEN]")
	}
	if token2 != "" {
		out = strings.ReplaceAll(out, token2, "[REDACTED_LOCAL_TOKEN]")
	}
	return out
}

func ExtractHighestCursor(text string, fallback int) int {
	best := fallback
	for _, m := range nextSinceIDRe.FindAllStringSubmatch(text, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n > best {
			best = n
		}
	}
	for _, m := range msgIDBracketRe.FindAllStringSubmatch(text, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n > best {
			best = n
		}
	}
	return best
}

func ExtractToolText(resp map[string]any) string {
	res, _ := resp["result"].(map[string]any)
	if res == nil {
		return ""
	}
	raw, _ := res["content"].([]any)
	var parts []string
	for _, item := range raw {
		if m, ok := item.(map[string]any); ok {
			if t, ok2 := m["text"].(string); ok2 && t != "" {
				parts = append(parts, t)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func (u *UpstreamCaller) Call(ctx context.Context, req map[string]any) map[string]any {
	idVal, hasID := req["id"]
	method, _ := req["method"].(string)

	if method == "initialize" {
		if params, ok := req["params"].(map[string]any); ok && params != nil {
			if pv, ok2 := params["protocolVersion"].(string); ok2 {
				params["protocolVersion"] = NegotiateMCPVersion(pv)
			}
		}
	}

	var toolName string
	var toolRoom string
	var toolThreadID int
	if method == "tools/call" {
		params, _ := req["params"].(map[string]any)
		if params != nil {
			toolName, _ = params["name"].(string)
			if len(u.ArenaStrictTools) > 0 {
				allowed := false
				for _, a := range u.ArenaStrictTools {
					if a == toolName {
						allowed = true
						break
					}
				}
				if !allowed {
					if !hasID {
						return nil
					}
					return makeRPCError(idVal, -32601, fmt.Sprintf("tool %q disabled under arena_strict_tools profile", toolName), nil)
				}
			}
			if args, ok := params["arguments"].(map[string]any); ok && args != nil {
				if r, ok2 := args["room"].(string); ok2 {
					toolRoom = r
				}
				switch tv := args["thread_id"].(type) {
				case float64:
					toolThreadID = int(tv)
				case int:
					toolThreadID = tv
				}
			}
		}
	}

	if u.BoardURL == "" || u.UpstreamToken == "" {
		if !hasID {
			return nil
		}
		return makeRPCError(idVal, -32001, "missing upstream Switchboard endpoint or bearer token", nil)
	}

	body, err := json.Marshal(req)
	if err != nil {
		if !hasID {
			return nil
		}
		return makeRPCError(idVal, -32603, "failed to encode JSON-RPC request", nil)
	}

	endpoint := u.BoardURL + "/mcp"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		if !hasID {
			return nil
		}
		return makeRPCError(idVal, -32603, "invalid upstream endpoint", nil)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+u.UpstreamToken)
	if method != "" {
		httpReq.Header.Set("Mcp-Method", method)
	}

	httpReq.GetBody = nil // the transport must never send the message a second time

	// failed reports a call without a usable answer. The board may have kept a write by then, and only a
	// reader of the thread can tell.
	write := toolName != "" && !ReadOnlyTools[toolName]
	failed := func(code int, msg string, sent bool, data map[string]any) map[string]any {
		if data == nil {
			data = map[string]any{}
		}
		data["retryable"] = !write || !sent
		if write && sent {
			msg += ". " + unknown
			data["outcome"] = "unknown"
		}
		return makeRPCError(idVal, code, msg, data)
	}

	resp, err := u.Client.Do(httpReq)
	if err != nil {
		if !hasID {
			return nil
		}
		cleanErr := scrubSecrets(err.Error(), u.UpstreamToken, "")
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			return failed(-32000, "the board could not be reached. Nothing was sent. "+cleanErr, false, nil)
		}
		return failed(-32000, "upstream transport error: "+cleanErr, true, nil)
	}
	defer resp.Body.Close()
	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if readErr != nil {
		if !hasID {
			return nil
		}
		return failed(-32000, "failed reading upstream response", true, nil)
	}

	if !hasID {
		return nil
	}

	trimmed := bytes.TrimSpace(respBytes)
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("upstream HTTP %d", resp.StatusCode)
		var parsed map[string]any
		if len(trimmed) > 0 && json.Unmarshal(trimmed, &parsed) == nil {
			if rpcErr, ok := parsed["error"].(map[string]any); ok && rpcErr != nil {
				parsed["id"] = idVal
				parsed["jsonrpc"] = "2.0"
				if why, _ := rpcErr["message"].(string); write && resp.StatusCode >= 500 {
					rpcErr["message"] = why + ". " + unknown
				}
				return parsed
			}
			if eStr, ok := parsed["error"].(string); ok && eStr != "" {
				msg = fmt.Sprintf("upstream HTTP %d: %s", resp.StatusCode, eStr)
			}
		} else if len(trimmed) > 0 {
			snippet := string(trimmed)
			if len(snippet) > 240 {
				snippet = snippet[:240]
			}
			msg = fmt.Sprintf("upstream HTTP %d: %s", resp.StatusCode, snippet)
		}
		msg = scrubSecrets(msg, u.UpstreamToken, "")
		data := map[string]any{"http_status": resp.StatusCode}
		if resp.StatusCode >= 500 {
			return failed(-32000-resp.StatusCode, msg, true, data)
		}
		return makeRPCError(idVal, -32000-resp.StatusCode, msg, data)
	}

	if len(trimmed) == 0 {
		return failed(-32603, "empty JSON-RPC body from upstream on request with ID", true, nil)
	}

	var rpcResp map[string]any
	if err := json.Unmarshal(trimmed, &rpcResp); err != nil {
		return failed(-32700, "invalid JSON returned by upstream MCP server", true, nil)
	}
	rpcResp["id"] = idVal
	if _, ok := rpcResp["jsonrpc"]; !ok {
		rpcResp["jsonrpc"] = "2.0"
	}

	if method == "initialize" {
		if resObj, ok := rpcResp["result"].(map[string]any); ok && resObj != nil {
			pv, _ := resObj["protocolVersion"].(string)
			resObj["protocolVersion"] = NegotiateMCPVersion(pv)
		}
	} else if method == "tools/list" {
		EnrichToolsListResult(rpcResp, u.ArenaStrictTools, u.IncludeMuxTools)
	} else if method == "tools/call" && toolName == "board_wait" && u.OnWaitCheckinReq != nil {
		txt := ExtractToolText(rpcResp)
		for _, m := range waitReqIDRe.FindAllStringSubmatch(txt, -1) {
			u.OnWaitCheckinReq(toolRoom, toolThreadID, m[1])
		}
	}
	return rpcResp
}

func ServeJSONRPCStream(ctx context.Context, r io.Reader, w io.Writer, handle func(context.Context, map[string]any) map[string]any) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var writeMu sync.Mutex
	writeJSON := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_, _ = w.Write(append(b, '\n'))
	}

	var wg sync.WaitGroup
	waits := newWaitSet(ctx)
	defer waits.end()
	for {
		if ctx.Err() != nil {
			break
		}
		line, err := readLineBounded(br, 8*1024*1024)
		if len(bytes.TrimSpace(line)) > 0 {
			rawLine := append([]byte(nil), bytes.TrimSpace(line)...)
			wg.Add(1)
			callCtx, done := waits.begin(ctx, rawLine)
			go func(payload []byte) {
				defer wg.Done()
				if answer, refused := refuseBatchedWait(payload); refused {
					if answer != nil {
						writeJSON(json.RawMessage(answer))
					}
					return
				}
				if payload[0] == '[' {
					var batch []map[string]any
					if uErr := json.Unmarshal(payload, &batch); uErr != nil {
						writeJSON(makeRPCError(nil, -32700, "Parse error: invalid JSON-RPC batch", nil))
						return
					}
					if len(batch) == 0 {
						writeJSON(makeRPCError(nil, -32600, "Invalid Request: empty batch", nil))
						return
					}
					var bwg sync.WaitGroup
					resSlice := make([]map[string]any, len(batch))
					for i, item := range batch {
						bwg.Add(1)
						go func(idx int, reqItem map[string]any) {
							defer bwg.Done()
							resSlice[idx] = handle(ctx, reqItem)
						}(i, item)
					}
					bwg.Wait()
					outBatch := make([]map[string]any, 0, len(resSlice))
					for _, rItem := range resSlice {
						if rItem != nil {
							outBatch = append(outBatch, rItem)
						}
					}
					if len(outBatch) > 0 {
						writeJSON(outBatch)
					}
					return
				}
				var single map[string]any
				if uErr := json.Unmarshal(payload, &single); uErr != nil {
					writeJSON(makeRPCError(nil, -32700, "Parse error: malformed JSON", nil))
					return
				}
				if resp := handle(callCtx, single); !done() && resp != nil {
					writeJSON(resp)
				}
			}(rawLine)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			waits.end()
			wg.Wait()
			return err
		}
	}
	waits.end() // the app is gone
	wg.Wait()
	return nil
}

func readLineBounded(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		buf = append(buf, frag...)
		if len(buf) > maxBytes {
			return nil, fmt.Errorf("JSON-RPC frame exceeds %d bytes", maxBytes)
		}
		if !isPrefix || err != nil {
			return buf, err
		}
	}
}

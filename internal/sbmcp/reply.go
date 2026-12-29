package sbmcp

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// ErrorReplies returns one JSON-RPC 2.0 error response for every request ID in
// raw: a single object when raw holds one message, an array when it holds a
// batch, all on one line. Notifications (no id) and client responses (no
// method) are never answered, so nil is returned when nothing needs a reply.
//
// IDs are copied byte for byte, so large numbers survive untouched. JSON that
// cannot be parsed is answered once with id null and code -32700; an empty
// batch, and any invalid element inside a batch, is answered with id null and
// code -32600.
func ErrorReplies(raw []byte, code int, msg string) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil // nothing received, nothing to answer
	}
	if trimmed[0] == '[' {
		return batchReplies(trimmed, code, msg)
	}
	return messageReplies(trimmed, code, msg)
}

// batchReplies answers a JSON-RPC batch: one error reply per request element,
// in order. The batch itself must parse; an empty batch is an invalid request.
func batchReplies(raw []byte, code int, msg string) []byte {
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		return errorReply(nil, -32700, msg)
	}
	if len(elems) == 0 {
		return errorReply(nil, -32600, msg)
	}
	var replies [][]byte
	for _, el := range elems {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(el, &obj); err != nil {
			replies = append(replies, errorReply(nil, -32600, msg))
			continue
		}
		if r, ok := replyForObject(obj, code, msg); ok {
			replies = append(replies, r)
		}
	}
	if len(replies) == 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, r := range replies {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(r)
	}
	buf.WriteByte(']')
	return buf.Bytes()
}

// messageReplies answers a single JSON-RPC message.
func messageReplies(raw []byte, code int, msg string) []byte {
	if raw[0] == '{' {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return errorReply(nil, -32700, msg)
		}
		if r, ok := replyForObject(obj, code, msg); ok {
			return r
		}
		return nil
	}
	// Not an object: it is a parse error only if it is also not valid JSON;
	// valid JSON that is not an object can never be a request.
	var probe json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return errorReply(nil, -32700, msg)
	}
	return errorReply(nil, -32600, msg)
}

// replyForObject decides whether one JSON-RPC object needs an error reply and,
// if so, which one. ok is false for notifications (method, no id) and for
// client responses (id plus result or error, no method).
func replyForObject(obj map[string]json.RawMessage, code int, msg string) ([]byte, bool) {
	method, hasMethod := obj["method"]
	id, hasID := obj["id"]
	if hasMethod {
		switch {
		case !isString(method):
			return errorReply(nil, -32600, msg), true // malformed method: invalid request
		case !hasID:
			return nil, false // notification: never answered
		case !isID(id):
			return errorReply(nil, -32600, msg), true // malformed id: answer with null
		default:
			return errorReply(id, code, msg), true
		}
	}
	if _, ok := obj["result"]; ok {
		return nil, false // client response
	}
	if _, ok := obj["error"]; ok {
		return nil, false // client response
	}
	return errorReply(nil, -32600, msg), true // neither request nor response
}

// isString reports whether the compact JSON value v is a string.
func isString(v json.RawMessage) bool {
	return len(v) > 0 && v[0] == '"'
}

// isID reports whether the compact JSON value v is a legal JSON-RPC id:
// a string, a number, or null.
func isID(v json.RawMessage) bool {
	if len(v) == 0 {
		return false
	}
	switch v[0] {
	case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return true
	case 'n':
		return string(v) == "null"
	}
	return false
}

// errorReply renders one error response on a single line. The id is embedded
// byte for byte (nil means the JSON null used for unanswerable requests) and
// msg is JSON-quoted, so no raw newline can leak into the output.
func errorReply(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	msgJSON, err := json.Marshal(msg)
	if err != nil {
		msgJSON = []byte(`""`) // unreachable: a plain string never fails to marshal
	}
	return []byte(`{"jsonrpc":"2.0","id":` + string(id) + `,"error":{"code":` +
		strconv.Itoa(code) + `,"message":` + string(msgJSON) + `}}`)
}

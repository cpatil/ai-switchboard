package sbmcp

import (
	"encoding/json"
	"testing"
)

// Task 1: func ErrorReplies(raw []byte, code int, msg string) []byte
// One JSON-RPC error response per request ID in raw, or nil when nothing needs an answer.
func TestErrorReplies(t *testing.T) {
	type e struct{ Code int }
	type r struct {
		JSONRPC string
		ID      json.RawMessage
		Error   *e
	}
	for _, c := range []struct {
		name, in string
		batch    bool
		ids      []string
		code     int
	}{
		{"number", `{"jsonrpc":"2.0","id":7,"method":"x"}`, false, []string{"7"}, -32000},
		{"string", `{"jsonrpc":"2.0","id":"a\"b","method":"x"}`, false, []string{`"a\"b"`}, -32000},
		{"big number kept exactly", `{"jsonrpc":"2.0","id":9007199254740993,"method":"x"}`, false, []string{"9007199254740993"}, -32000},
		{"notification", `{"jsonrpc":"2.0","method":"x"}`, false, nil, 0},
		{"client response", `{"jsonrpc":"2.0","id":3,"result":{}}`, false, nil, 0},
		{"batch", `[{"jsonrpc":"2.0","id":1,"method":"x"},{"jsonrpc":"2.0","method":"n"},{"jsonrpc":"2.0","id":2,"method":"y"}]`, true, []string{"1", "2"}, -32000},
		{"batch of notifications", `[{"jsonrpc":"2.0","method":"n"}]`, false, nil, 0},
		{"bad JSON", `{"id":`, false, []string{"null"}, -32700},
		{"empty batch", `[]`, false, []string{"null"}, -32600},
		{"null is not a request", `null`, false, []string{"null"}, -32600},
		{"null in a batch", `[null]`, true, []string{"null"}, -32600},
		{"number in a batch", `[3]`, true, []string{"null"}, -32600},
		{"names are case-sensitive", `{"jsonrpc":"2.0","Id":1,"Method":"x"}`, false, []string{"null"}, -32600},
		{"method is not a string", `{"jsonrpc":"2.0","id":1,"method":5}`, false, []string{"null"}, -32600},
		{"id is an object", `{"jsonrpc":"2.0","id":{},"method":"x"}`, false, []string{"null"}, -32600},
		{"HTML characters kept exactly", `{"jsonrpc":"2.0","id":"<a&b>","method":"x"}`, false, []string{`"<a&b>"`}, -32000},
		{"decimal kept exactly", `{"jsonrpc":"2.0","id":1.50e3,"method":"x"}`, false, []string{"1.50e3"}, -32000},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := ErrorReplies([]byte(c.in), -32000, "upstream \"down\"\n")
			if c.ids == nil {
				if out != nil {
					t.Fatalf("want nil, got %s", out)
				}
				return
			}
			var got []r
			if c.batch {
				if err := json.Unmarshal(out, &got); err != nil {
					t.Fatalf("%v in %s", err, out)
				}
			} else {
				var one r
				if err := json.Unmarshal(out, &one); err != nil {
					t.Fatalf("%v in %s", err, out)
				}
				// Raw null decodes to a nil RawMessage only for a missing id: check the key is present.
				var keys map[string]json.RawMessage
				_ = json.Unmarshal(out, &keys)
				one.ID = keys["id"]
				got = []r{one}
			}
			if len(got) != len(c.ids) {
				t.Fatalf("want %d replies, got %s", len(c.ids), out)
			}
			for i := range got {
				if string(got[i].ID) != c.ids[i] || got[i].JSONRPC != "2.0" || got[i].Error == nil || got[i].Error.Code != c.code {
					t.Errorf("reply %d wrong: %s", i, out)
				}
			}
			for _, b := range out {
				if b == '\n' {
					t.Error("reply must be one line")
				}
			}
		})
	}
}

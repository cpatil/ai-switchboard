package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ai-switchboard/ai-switchboard/internal/sbmcp"
)

// "sb-mcp join" against a real board, with the background helper running all the time.
func TestJoinProfileWithARunningHelper(t *testing.T) {
	f := setupInvite(t)
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	cfg := filepath.Join(t.TempDir(), "conf", "profiles.json")
	join := func(id string) (string, error) {
		l, _, _, err := f.b.MakeInvite(f.admin, id, false)
		if err != nil {
			t.Fatal(err)
		}
		return sbmcp.JoinProfile(context.Background(), srv.Client(), cfg, "work", "", srv.URL+l[strings.Index(l, "/b/"):])
	}
	profile := func() sbmcp.Profile {
		c, err := sbmcp.LoadConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c.Profiles["work"]
	}
	said, err := join(f.cred.ID)
	first := profile()
	if err != nil || !strings.Contains(said, "Connected as claude,") || first.Handle != "claude" || first.LocalToken == "" {
		t.Fatalf("%v\n%s", err, said)
	}
	if strings.Contains(said, first.UpstreamToken) || strings.Contains(said, first.LocalToken) {
		t.Fatal("the output holds a key")
	}
	d, err := sbmcp.NewDaemon(cfg, filepath.Join(t.TempDir(), "s"), "inmem")
	if err != nil {
		t.Fatal(err)
	}
	d.UpstreamTransport = http.DefaultTransport
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	post := func() string {
		r := httptest.NewRequest("POST", "http://127.0.0.1:18790/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_post","arguments":{"room":"general","thread_topic":"From the helper","content":"ordinary test message","privacy_attestation":"abstract_no_pii"}}}`))
		r.Header.Set("Authorization", "Bearer "+first.LocalToken)
		w := httptest.NewRecorder()
		d.HTTPHandler().ServeHTTP(w, r)
		return w.Body.String()
	}
	if a := post(); !strings.Contains(a, "as claude") {
		t.Fatal(a)
	}
	time.Sleep(10 * time.Millisecond) // a later file time

	// The same agent again: the helper must take the new pass without a restart.
	if _, err := join(f.cred.ID); err != nil {
		t.Fatal(err)
	}
	if a := post(); !strings.Contains(a, "as claude") {
		t.Fatal("the helper kept the old pass: " + a)
	}
	time.Sleep(10 * time.Millisecond)

	// Another agent: apps keep their local key, and post as the new agent.
	said, err = join(f.agent.ID)
	if err != nil || !strings.Contains(said, "no longer claude") || profile().LocalToken != first.LocalToken {
		t.Fatalf("%v\n%s", err, said)
	}
	if a := post(); !strings.Contains(a, "as chatgpt") {
		t.Fatal(a)
	}

	// A link for a paused agent changes nothing.
	l, _, _, err := f.b.MakeInvite(f.admin, f.cred.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.manageAgent(f.admin, agentChange{ID: f.cred.ID, Action: "freeze"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sbmcp.JoinProfile(ctx, srv.Client(), cfg, "work", "", srv.URL+l[strings.Index(l, "/b/"):]); err == nil {
		t.Fatal("joined as a paused agent")
	}
	if a := post(); !strings.Contains(a, "as chatgpt") {
		t.Fatal(a)
	}
}

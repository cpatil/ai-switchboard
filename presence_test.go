package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ai-switchboard/ai-switchboard/internal/sbmcp"
)

// Each way to connect, on a real board: who the user is told they are, what a change of agent does to an open chat,
// and whom the board sees as present.
func TestIdentityAndPresenceForEachClientMode(t *testing.T) {
	f := setupInvite(t)
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	dir, err := os.MkdirTemp("/tmp", "sbpres-*") // short, because a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cfg, sock := filepath.Join(dir, "c", "profiles.json"), filepath.Join(dir, "s")
	ids := map[string]string{"claude": f.cred.ID, "chatgpt": f.agent.ID}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	become := func(agent string) string {
		t.Helper()
		l, _, _, err := f.b.MakeInvite(f.admin, ids[agent], false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sbmcp.JoinProfile(ctx, srv.Client(), cfg, "work", "", srv.URL+l[strings.Index(l, "/b/"):]); err != nil {
			t.Fatal(err)
		}
		c, err := sbmcp.LoadConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c.Profiles["work"].LocalToken
	}
	key := become("claude")
	d, err := sbmcp.NewDaemon(cfg, sock, "none")
	if err != nil {
		t.Fatal(err)
	}
	d.UpstreamTransport = http.DefaultTransport
	if err := d.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	present := func(agent string, want int) {
		t.Helper()
		got := -1
		for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			f.b.subMu.Lock()
			got = f.b.sseCount[ids[agent]]
			f.b.subMu.Unlock()
			if got == want {
				return
			}
		}
		t.Fatalf("the board sees %d connections of %s, want %d", got, agent, want)
	}
	n := 0
	answered := func(agent string, want bool) {
		t.Helper()
		n++ // a new thread, because an agent is asked at most once in two minutes per thread
		m, _, err := f.b.SubmitPost(f.admin, "", "ordinary question", "general", "all", "abstract_no_pii", 0, fmt.Sprintf("Question %d", n), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.b.RequestCheckin(f.admin, "general", m.ThreadID, agent, time.Now()); err != nil {
			t.Fatal(err)
		}
		got := false
		for end := time.Now().Add(1200 * time.Millisecond); !got && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			f.b.checkinMu.Lock()
			got = f.b.checkins.Threads[checkinKey("general", m.ThreadID)].Asks[agent].PongMs != 0
			f.b.checkinMu.Unlock()
		}
		if got != want {
			t.Fatalf("check-in of %s answered: %v, want %v", agent, got, want)
		}
	}
	const (
		hello = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
		rooms = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"board_rooms","arguments":{}}}`
		res   = `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`
	)
	paused := func(a string) {
		t.Helper()
		if !strings.Contains(a, "now belongs to") || !strings.Contains(a, "Nothing was sent") || strings.Contains(a, "general") || strings.Contains(a, "topics") {
			t.Fatal(a)
		}
	}
	works := func(a string) {
		t.Helper()
		if !strings.Contains(a, `"result"`) || strings.Contains(a, `"isError":true`) {
			t.Fatal(a)
		}
	}

	// Mode 1: the command "sb-mcp shim".
	type chat struct {
		say   func(string) string
		close func()
	}
	command := func(agent string) chat {
		t.Helper()
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		go func() {
			_ = sbmcp.RunShim(ctx, sock, key, "", cfg, inR, outW)
			_ = outW.Close()
		}()
		r := bufio.NewReader(outR)
		c := chat{func(q string) string {
			_, _ = io.WriteString(inW, q+"\n")
			a, _ := r.ReadString('\n')
			return a
		}, func() { _ = inW.Close() }}
		if a := c.say(hello); !strings.Contains(a, "You are connected as "+agent+" on ") {
			t.Fatal(a)
		}
		return c
	}
	one := command("claude")
	works(one.say(rooms))
	present("claude", 1)
	answered("claude", true)

	become("chatgpt")
	present("claude", 0)
	present("chatgpt", 0)
	answered("chatgpt", false)
	paused(one.say(rooms))
	paused(one.say(res))
	paused(one.say(hello))

	two, three := command("chatgpt"), command("chatgpt")
	present("chatgpt", 1) // one shared stream
	answered("chatgpt", true)
	paused(one.say(rooms))
	three.close()
	time.Sleep(100 * time.Millisecond)
	works(two.say(rooms))
	answered("chatgpt", true)
	go two.say(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"board_wait","arguments":{"room":"general","room_wide":true,"timeout_s":25}}}`)
	time.Sleep(200 * time.Millisecond)
	two.close() // while it waits
	present("chatgpt", 0)
	answered("chatgpt", false) // chat one is still open
	one.close()

	// Mode 2: the local web address, with a session.
	web := httptest.NewServer(d.HTTPHandler())
	defer web.Close()
	ask := func(session, body string) (string, string) {
		t.Helper()
		r, _ := http.NewRequest("POST", web.URL+"/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		if session != "" {
			r.Header.Set("Mcp-Session-Id", session)
		}
		w, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Error(err)
			return "", ""
		}
		defer w.Body.Close()
		b, _ := io.ReadAll(w.Body)
		return string(b), w.Header.Get("Mcp-Session-Id")
	}
	listen := func(session string) func() {
		c, stop := context.WithCancel(ctx)
		r, _ := http.NewRequestWithContext(c, "GET", web.URL+"/mcp", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Accept", "text/event-stream")
		r.Header.Set("Mcp-Session-Id", session)
		w, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return func() { stop(); w.Body.Close() }
	}
	a, session := ask("", hello)
	if !strings.Contains(a, "You are connected as chatgpt on ") || session == "" {
		t.Fatal(a)
	}
	a, _ = ask(session, rooms)
	works(a)
	present("chatgpt", 0) // no open stream, so it cannot be reached
	stop := listen(session)
	defer stop()
	present("chatgpt", 1)
	answered("chatgpt", true)
	become("claude")
	present("chatgpt", 0)
	present("claude", 0)
	answered("claude", false)
	a, _ = ask(session, rooms)
	paused(a)
	a, session = ask("", hello)
	if !strings.Contains(a, "You are connected as claude on ") {
		t.Fatal(a)
	}
	a, _ = ask(session, rooms)
	works(a)

	// A session that ends takes its event stream and its wait with it, but not the agent's other sessions.
	_, other := ask("", hello)
	stopOther, stopThis := listen(other), listen(session)
	defer stopOther()
	defer stopThis()
	present("claude", 1)
	waits := func(want int) {
		t.Helper()
		got := -1
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			f.b.subMu.Lock()
			got = f.b.waitCount[ids["claude"]]
			f.b.subMu.Unlock()
			if got == want {
				return
			}
		}
		t.Fatalf("the board sees %d waits, want %d", got, want)
	}
	const park = `{"jsonrpc":"2.0","id":"w","method":"tools/call","params":{"name":"board_wait","arguments":{"room":"general","room_wide":true,"timeout_s":25}}}`
	go ask(session, park)
	waits(1)
	ask(session, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w"}}`)
	waits(0)
	// A wait in a batch could not be ended alone, so the batch is refused and none of it is sent.
	const post = `{"jsonrpc":"2.0","id":"p","method":"tools/call","params":{"name":"board_post","arguments":{"room":"general","thread_topic":"Batched","content":"ordinary batched message","privacy_attestation":"abstract_no_pii"}}}`
	for _, body := range []string{"[" + park + "]", "[" + post + "," + park + "]"} {
		began := time.Now()
		a, _ = ask(session, body)
		if strings.Count(a, "send board_wait by itself") != strings.Count(body, `"id"`) || time.Since(began) > 5*time.Second {
			t.Fatal(time.Since(began), a)
		}
		waits(0)
	}
	if a, _ = ask(session, "["+rooms+","+post+"]"); !strings.Contains(a, "Posted verified") {
		t.Fatal(a) // other batches still work
	}
	go ask(other, park)
	waits(1)
	go ask(session, park)
	waits(2)
	a, _ = ask(session, `[`+strings.Replace(park, `"w"`, `"c"`, 1)+`,{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w"}}]`)
	if !strings.Contains(a, "Nothing was sent") {
		t.Fatal(a)
	}
	time.Sleep(300 * time.Millisecond)
	waits(2) // a refused batch does nothing at all
	ask(session, `[{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w"}}]`)
	waits(1) // the other session's wait has the same ID and stays
	ask(other, `[{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w"}}]`)
	waits(0)
	go ask(session, park)
	waits(1)
	end := func(id string) {
		r, _ := http.NewRequest("DELETE", web.URL+"/mcp", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Mcp-Session-Id", id)
		w, err := http.DefaultClient.Do(r)
		if err != nil || w.StatusCode != http.StatusNoContent {
			t.Fatal(err, w)
		}
		w.Body.Close()
	}
	end(session)
	waits(0)
	answered("claude", true)
	end(other)
	present("claude", 0)
	answered("claude", false) // both streams were never closed by the app

	// Mode 3: the local web address without a session.
	for _, body := range []string{rooms, res} {
		if a, _ = ask("", body); !strings.Contains(a, "has no session") || !strings.Contains(a, "sb-mcp shim --profile work") {
			t.Fatal(a)
		}
	}
	present("claude", 0)
}

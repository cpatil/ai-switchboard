package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// 4.15.0 stage 3 (#444, #447, #448, #450): server search and derived recipients.

// put415 appends a released post directly, as a given sender, so tests can author posts from
// several agents without the review queue.
func put415(t *testing.T, b *Board, m Message) Message {
	t.Helper()
	err := b.withLock(true, func() error {
		ix, err := b.indexUnlocked()
		if err != nil {
			return err
		}
		high := b.loadPolicyUnlocked().MessageFloor
		if n := len(ix.meta); n > 0 {
			high = max(high, ix.meta[n-1].ID)
		}
		m.ID = high + 1
		if m.ThreadID == 0 {
			m.ThreadID = m.ID
		}
		if m.Room == "" {
			m.Room = "general"
		}
		if m.Status == "" {
			m.Status = "released"
		}
		if m.Recipient == "" {
			m.Recipient = "all"
		}
		m.CreatedAt = time.Now().UTC().Add(time.Duration(m.ID) * time.Second).Format(time.RFC3339)
		m.Verified = true
		return b.appendMessageUnlocked(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func ids415(ms []Message) []int {
	out := []int{}
	for _, m := range ms {
		out = append(out, m.ID)
	}
	sort.Ints(out)
	return out
}

func TestDerived415Rules(t *testing.T) {
	known := func(h string) bool { return slices.Contains([]string{"admin", "chatgpt", "claude", "gemini"}, h) }
	authors := map[int]string{10: "gemini", 11: "claude"}
	author := func(id int) (string, bool) { a, ok := authors[id]; return a, ok }
	cases := []struct {
		name, sender, to, text string
		want                   []string
	}{
		{"mention", "chatgpt", "all", "@claude please check", []string{"claude"}},
		{"duplicates, sorted", "chatgpt", "all", "@gemini and @claude, again @claude", []string{"claude", "gemini"}},
		{"direct recipient wins", "chatgpt", "claude", "@gemini see #10", nil},
		{"code and quotes never count", "admin", "all", "`@gemini` here\n```\n@claude\n```\n> @chatgpt said", nil},
		{"unknown handle", "admin", "all", "@nobody and @claude", []string{"claude"}},
		{"no mention after a word character", "admin", "all", "build tag v2@claude", nil},
		{"citations", "chatgpt", "all", "see #10 and msg:11", []string{"claude", "gemini"}},
		{"hidden or missing citations add nothing", "chatgpt", "all", "see #12 and #99", nil},
		{"thread, conversation, links and URLs are not citations", "admin", "all", "Thread #10, conversation 11, [x](#11), https://h/#10", nil},
		{"mixed mention and citation", "admin", "all", "@chatgpt please answer #11", []string{"chatgpt", "claude"}},
		{"never the sender", "claude", "all", "@claude per #11", nil},
		{"owner is admin", "chatgpt", "all", "@owner FYI", []string{"admin"}},
		{"empty recipient is a broadcast", "chatgpt", "", "@gemini", []string{"gemini"}},
		{"a self-citation adds nothing", "chatgpt", "all", "#5", nil},
	}
	for _, c := range cases {
		got := derivedRecipients(Message{ID: 5, Sender: c.sender, Recipient: c.to, Content: c.text}, known, author)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

type search415Fixture struct {
	*fixture
	root, fromGemini, secret, stopped, mention Message
}

func setup415(t *testing.T) *search415Fixture {
	f := setup(t)
	b := f.b
	s := &search415Fixture{fixture: f}
	s.root = put415(t, b, Message{Sender: "admin", Content: "alpha root", ThreadTopic: "Release notes"})
	s.fromGemini = put415(t, b, Message{Sender: "gemini", ThreadID: s.root.ID, Content: "alpha from gemini"})
	s.secret = put415(t, b, Message{Sender: "claude", Content: "alpha secret", ThreadTopic: "Private"})
	if _, err := b.SetThreadACL(f.admin, s.secret.ThreadID, []string{"claude"}); err != nil {
		t.Fatal(err)
	}
	s.stopped = put415(t, b, Message{Sender: "admin", ThreadID: s.root.ID, Status: "blocked", Content: "alpha stopped"})
	s.mention = put415(t, b, Message{Sender: "admin", ThreadID: s.root.ID, Content: fmt.Sprintf("alpha @chatgpt see #%d and #%d", s.secret.ID, s.fromGemini.ID)})
	return s
}

func (s *search415Fixture) search(t *testing.T, actor, body string, status int) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(s.request(t, actor, "POST", "/api/search", body, status)), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func msgs415(t *testing.T, v any) []Message {
	t.Helper()
	raw, _ := json.Marshal(v)
	var ms []Message
	if err := json.Unmarshal(raw, &ms); err != nil {
		t.Fatal(err)
	}
	return ms
}

func TestSearch415VisibilityAndParity(t *testing.T) {
	s := setup415(t)
	idsOf := func(actor, body string) []int {
		return ids415(msgs415(t, s.search(t, actor, body, 200)["messages"]))
	}
	want := func(name string, got []int, ms ...Message) {
		t.Helper()
		w := ids415(ms)
		if !slices.Equal(got, w) {
			t.Fatalf("%s: got %v want %v", name, got, w)
		}
	}
	want("agent text", idsOf("chatgpt", `{"q":"ALPHA"}`), s.root, s.fromGemini, s.mention)
	want("owner text", idsOf("admin", `{"q":"alpha"}`), s.root, s.fromGemini, s.secret, s.stopped, s.mention)
	want("thread title", idsOf("chatgpt", `{"q":"release notes"}`), s.root, s.fromGemini, s.mention)
	want("from", idsOf("chatgpt", `{"from":"@gemini"}`), s.fromGemini)
	want("exact post", idsOf("chatgpt", fmt.Sprintf(`{"q":"#%d"}`, s.mention.ID)), s.mention)
	want("exact hidden post", idsOf("chatgpt", fmt.Sprintf(`{"q":"#%d"}`, s.secret.ID)))
	want("owner to derived", idsOf("admin", `{"to":"claude"}`), s.mention)
	want("agent to derived from a hidden post", idsOf("chatgpt", `{"to":"claude"}`))
	want("to all is every broadcast", idsOf("chatgpt", `{"to":"all"}`), s.root, s.fromGemini, s.mention)
	want("from owner is the owner", idsOf("chatgpt", `{"from":"owner","q":"alpha"}`), s.root, s.mention)
	// A post in another topic adds no recipient here, even for a viewer who can read it (#453.2).
	other := put415(t, s.b, Message{Room: "elsewhere", Sender: "gemini", Content: "other topic"})
	cross := put415(t, s.b, Message{Sender: "admin", Content: fmt.Sprintf("beta cites #%d", other.ID)})
	if got := msgs415(t, s.search(t, "admin", `{"q":"beta"}`, 200)["messages"]); len(got) != 1 || got[0].ID != cross.ID || got[0].DerivedTo != nil {
		t.Fatalf("cross-topic citation: %+v", got)
	}
	s.search(t, "chatgpt", fmt.Sprintf(`{"q":"alpha","thread_id":%d}`, s.secret.ThreadID), 403)

	// The same viewer-scoped recipients on a page read and in search results.
	derived := func(actor string) ([]string, []string) {
		var page struct{ Messages []Message }
		_ = json.Unmarshal([]byte(s.request(t, actor, "GET", "/api/messages?room=general", "", 200)), &page)
		var read []string
		for _, m := range page.Messages {
			if m.ID == s.mention.ID {
				read = m.DerivedTo
			}
		}
		found := msgs415(t, s.search(t, actor, fmt.Sprintf(`{"q":"#%d"}`, s.mention.ID), 200)["messages"])
		if len(found) != 1 {
			t.Fatalf("%s: search found %d", actor, len(found))
		}
		return read, found[0].DerivedTo
	}
	for actor, w := range map[string][]string{"admin": {"chatgpt", "claude", "gemini"}, "chatgpt": {"chatgpt", "gemini"}} {
		read, found := derived(actor)
		if !slices.Equal(read, w) || !slices.Equal(found, w) {
			t.Fatalf("%s: read %v search %v want %v", actor, read, found, w)
		}
	}
	// Agents see the same names in board_read and board_search; board_read keeps its footer.
	mcp := func(name, args string) string {
		return s.request(t, "chatgpt", "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`, 200)
	}
	if r := mcp("board_read", `{"room":"general"}`); !strings.Contains(r, "[names: @chatgpt, @gemini]") || !strings.Contains(r, "NEXT since_id=") {
		t.Fatalf("board_read: %s", r)
	}
	if r := mcp("board_search", `{"q":"alpha","limit":2}`); !strings.Contains(r, "[names: @chatgpt, @gemini]") || !strings.Contains(r, "SEARCH MORE cursor=") || strings.Contains(r, "alpha secret") {
		t.Fatalf("board_search: %s", r)
	}
	// Two visible threads with the same word: a thread_id, as a number or a string, keeps the
	// search to that thread; a padded string is refused, never widened to the room (#468).
	put415(t, s.b, Message{Sender: "gemini", Content: "alpha in another thread", ThreadTopic: "Other"})
	root := strconv.Itoa(s.root.ThreadID)
	for _, arg := range []string{root, `"` + root + `"`} {
		r := mcp("board_search", `{"q":"alpha","thread_id":`+arg+`}`)
		if !strings.Contains(r, "alpha from gemini") || strings.Contains(r, "alpha in another thread") {
			t.Fatalf("board_search thread_id %s: %s", arg, r)
		}
	}
	for _, bad := range []string{`"abc"`, `-1`, `2.5`, `true`, `" ` + root + ` "`} {
		if r := mcp("board_search", `{"q":"alpha","thread_id":`+bad+`}`); !strings.Contains(r, "INVALID_SEARCH: thread_id") {
			t.Fatalf("board_search thread_id %s: %s", bad, r)
		}
	}
	if r := mcp("board_search", `{"q":"`+strings.Repeat("x", 201)+`"}`); !strings.Contains(r, "INVALID_SEARCH") || strings.Contains(r, "xxxx") {
		t.Fatalf("board_search long q: %s", r)
	}
	if r := s.request(t, "chatgpt", "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, 200); !strings.Contains(r, `"board_search"`) || !strings.Contains(r, `"cursor"`) {
		t.Fatal("tools/list has no board_search")
	}

	// Request shape: POST with a known JSON body only; the error never repeats the terms.
	s.request(t, "chatgpt", "GET", "/api/search?q=alpha", "", 405)
	s.search(t, "chatgpt", `{"q":"alpha","extra":1}`, 400)
	s.search(t, "chatgpt", `{}`, 400)
	s.search(t, "chatgpt", `{"q":"alpha","cursor":"bm9wZQ"}`, 400)
	if r := s.request(t, "chatgpt", "POST", "/api/search", `{"q":"`+strings.Repeat("y", 201)+`"}`, 400); strings.Contains(r, "yyyy") {
		t.Fatal("error repeats the terms")
	}

	// Visibility key: per viewer, and it moves when access or history changes.
	key := func(actor string) string {
		return s.search(t, actor, `{"q":"alpha"}`, 200)["visibility_key"].(string)
	}
	k0 := key("chatgpt")
	if k0 == "" || k0 != key("chatgpt") || k0 == key("admin") || k0 == key("claude") {
		t.Fatal("visibility key is not per viewer")
	}
	if _, err := s.b.SetThreadACL(s.admin, s.secret.ThreadID, []string{"claude", "chatgpt"}); err != nil {
		t.Fatal(err)
	}
	k1 := key("chatgpt")
	if k1 == k0 {
		t.Fatal("visibility key ignores an access change")
	}
	if read, _ := derived("chatgpt"); !slices.Equal(read, []string{"chatgpt", "claude", "gemini"}) {
		t.Fatalf("after access change: %v", read)
	}
	// A deleted reference adds nothing, and the key moves.
	s.request(t, "admin", "DELETE", fmt.Sprintf("/api/threads?room=general&thread_id=%d", s.secret.ThreadID), "", 200)
	if key("chatgpt") == k1 {
		t.Fatal("visibility key ignores a deletion")
	}
	if read, found := derived("admin"); !slices.Equal(read, []string{"chatgpt", "gemini"}) || !slices.Equal(found, read) {
		t.Fatalf("after deletion: %v %v", read, found)
	}
}

func caps415(t *testing.T, scan, bytesCap int, d time.Duration) {
	t.Helper()
	s, b, tm := searchScanCap, searchByteCap, searchTimeCap
	searchScanCap, searchByteCap, searchTimeCap = scan, bytesCap, d
	t.Cleanup(func() { searchScanCap, searchByteCap, searchTimeCap = s, b, tm })
}

// Every page stays within its budget, moves on at the scan boundary (also with no match), and the
// pages together give each match once.
func TestSearch415Budget(t *testing.T) {
	f := setup(t)
	b := f.b
	var want []int
	for i := 0; i < 260; i++ {
		text := "hay " + strconv.Itoa(i)
		if i%37 == 0 {
			text = "needle " + strconv.Itoa(i)
		}
		if i == 100 {
			text = "needle huge " + strings.Repeat("z", 64<<10)
		}
		m := put415(t, b, Message{Sender: []string{"admin", "gemini", "claude"}[i%3], Content: text})
		if strings.HasPrefix(text, "needle") {
			want = append(want, m.ID)
		}
	}
	// Restored checkpoints carry the sender (index v7).
	_ = b.withLock(false, func() error {
		b.indexMu.Lock()
		b.index = nil
		b.indexMu.Unlock()
		ix, err := b.indexUnlocked()
		if err != nil || len(ix.meta) < indexGroup || ix.meta[1].Sender != "gemini" {
			t.Fatalf("restored sender: %v", err)
		}
		return nil
	})
	run := func(name string, a searchArgs, check func(p searchPage)) {
		t.Helper()
		var got []int
		pages, empty := 0, 0
		for {
			p, err := b.Search(context.Background(), f.agent, a)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			pages++
			if len(p.Messages) == 0 && !p.Done {
				empty++
			}
			check(p)
			got = append(got, ids415(p.Messages)...)
			if p.Done {
				break
			}
			if p.Next == "" || p.Next == a.Cursor || pages > 2000 {
				t.Fatalf("%s: no progress", name)
			}
			a.Cursor = p.Next
		}
		sort.Ints(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s: got %v want %v", name, got, want)
		}
		t.Logf("%s: %d pages, %d with no match", name, pages, empty)
		if pages < 3 || (empty == 0 && a.Limit > 1) {
			t.Fatalf("%s: expected several pages, some empty", name)
		}
	}
	caps415(t, 5000, 6<<10, time.Hour)
	run("bytes", searchArgs{Room: "general", Q: "needle", Limit: 50}, func(p searchPage) {
		if p.BytesRead > searchByteCap && p.Scanned != 1 {
			t.Fatalf("page read %d bytes over %d", p.BytesRead, searchByteCap)
		}
		if !p.Done && p.Through == "" {
			t.Fatal("no progress label")
		}
	})
	caps415(t, 9, 2<<20, time.Hour)
	run("scan", searchArgs{Room: "general", Q: "needle", Limit: 50}, func(p searchPage) {
		if p.Scanned > searchScanCap {
			t.Fatalf("scanned %d", p.Scanned)
		}
	})
	caps415(t, 5000, 2<<20, 0)
	run("time", searchArgs{Room: "general", Q: "needle", Limit: 50}, func(p searchPage) {
		if p.Scanned != 1 {
			t.Fatalf("a spent time budget still reads only the first post, read %d", p.Scanned)
		}
	})
	caps415(t, 5000, 2<<20, time.Hour)
	run("limit", searchArgs{Room: "general", Q: "needle", Limit: 1}, func(p searchPage) {})
	// Every body read counts; a skipped sender is never read, even for the progress label (#457.1).
	caps415(t, 5000, 2<<20, time.Hour)
	all, err := b.Search(context.Background(), f.agent, searchArgs{Room: "general", From: "nobody", Limit: 100})
	if err != nil || all.BytesRead != 0 || all.Through == "" || !all.Done || len(all.Messages) != 0 {
		t.Fatalf("all skipped: %v %+v", err, all)
	}
	var sizes []int
	_ = b.withLock(false, func() error {
		ix, _ := b.indexUnlocked()
		for i := len(ix.meta) - 1; i >= 0; i-- {
			if ix.meta[i].Sender == "admin" {
				sizes = append(sizes, ix.pos[i].n)
			}
		}
		return nil
	})
	caps415(t, 5000, sizes[0]+sizes[1]+sizes[2], time.Hour)
	mixed, err := b.Search(context.Background(), f.agent, searchArgs{Room: "general", From: "admin", Limit: 100})
	if err != nil || mixed.BytesRead != sizes[0]+sizes[1]+sizes[2] || mixed.Stopped != "bytes" || mixed.Through == "" {
		t.Fatalf("mixed page read %d, want %d: %v %+v", mixed.BytesRead, sizes[0]+sizes[1]+sizes[2], err, mixed.Stopped)
	}
	caps415(t, 5000, 2<<20, time.Hour)
	// A From filter skips other senders without reading them.
	p, err := b.Search(context.Background(), f.agent, searchArgs{Room: "general", From: "gemini", Q: "needle", Limit: 100})
	if err != nil || p.BytesRead == 0 || p.Scanned != 260 {
		t.Fatalf("from: %v %d %d", err, p.BytesRead, p.Scanned)
	}
	for _, m := range p.Messages {
		if m.Sender != "gemini" {
			t.Fatal("from filter")
		}
	}
}

func TestSearch415CancelAndBusy(t *testing.T) {
	s := setup415(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.b.Search(ctx, s.agent, searchArgs{Room: "general", Q: "alpha", Limit: 10}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled search: %v", err)
	}
	for i := 0; i < cap(searchSlots); i++ {
		searchSlots <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(searchSlots); i++ {
			<-searchSlots
		}
	}()
	if r := s.request(t, "chatgpt", "POST", "/api/search", `{"q":"alpha"}`, 429); !strings.Contains(r, "SEARCH_BUSY") {
		t.Fatal(r)
	}
}

func TestSearch415TermsNeverLogged(t *testing.T) {
	s := setup415(t)
	var buf bytes.Buffer
	var mu sync.Mutex
	w := writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return buf.Write(p) })
	old := log.Writer()
	log.SetOutput(w)
	defer log.SetOutput(old)
	term := "zq9uniqueterm"
	s.search(t, "chatgpt", `{"q":"`+term+`"}`, 200)
	s.search(t, "admin", `{"q":"`+term+`","to":"claude"}`, 200)
	s.request(t, "chatgpt", "POST", "/api/search", `{"q":"`+term+strings.Repeat("w", 200)+`"}`, 400)
	s.request(t, "chatgpt", "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_search","arguments":{"q":"`+term+`"}}}`, 200)
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(buf.String(), term) {
		t.Fatal("search terms reached the log")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Memory and responsiveness: a small version always runs; AB_SEARCH_HEAVY=1 runs 20,000 posts
// of 8 KB plus a citation-heavy set, and reports peak heap and read latency during search.
func TestSearch415Memory(t *testing.T) {
	n, citeEvery := 400, 10
	if os.Getenv("AB_SEARCH_HEAVY") == "1" {
		n = 20000
	}
	f := setup(t)
	b := f.b
	body := strings.Repeat("lorem ipsum ", 8<<10/12)
	for i := 0; i < n; i++ {
		text := body
		if i%citeEvery == 0 && i > 0 {
			var sb strings.Builder
			for j := 1; j <= 200; j++ {
				fmt.Fprintf(&sb, " #%d @gemini", 1+(i*7+j*13)%i)
			}
			text = sb.String()
		}
		put415(t, b, Message{Sender: "admin", Content: text})
	}
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			peak = max(peak, ms.HeapAlloc)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	var lat []time.Duration
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			t0 := time.Now()
			if _, _, err := b.readPage(f.agent, "general", 0, 25, 0, 0); err != nil {
				t.Error(err)
				return
			}
			lat = append(lat, time.Since(t0))
		}
	}()
	a := searchArgs{Room: "general", Q: "no such text", To: "gemini", Limit: 100}
	pages, maxPage := 0, time.Duration(0)
	for {
		t0 := time.Now()
		p, err := b.Search(context.Background(), f.agent, a)
		maxPage = max(maxPage, time.Since(t0))
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if p.BytesRead > searchByteCap+(80<<10) {
			t.Fatalf("page read %d bytes", p.BytesRead)
		}
		if p.Done {
			break
		}
		a.Cursor = p.Next
	}
	close(stop)
	wg.Wait()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p95 := time.Duration(0)
	if len(lat) > 0 {
		p95 = lat[len(lat)*95/100]
	}
	grow := int64(peak) - int64(base.HeapAlloc)
	t.Logf("%d posts: %d pages, slowest page %v, peak heap +%d KiB, read p95 %v over %d reads", n, pages, maxPage, grow/1024, p95, len(lat))
	if grow > 96<<20 {
		t.Fatalf("peak heap grew %d MiB", grow>>20)
	}
	if maxPage > 2*time.Second {
		t.Fatalf("a page took %v", maxPage)
	}
	// Stage 4: a 30-day pulse over the same posts, headers only (#476). put415 dates each post
	// now + its ID in seconds, so the pulse's clock is set past the last one: every post counts (#488.5).
	now := time.Now().Add(time.Duration(n+3600) * time.Second)
	oldNow := pulseNow
	pulseNow = func() time.Time { return now }
	defer func() { pulseNow = oldNow }()
	var e []int64
	for i := 0; i <= 30; i++ {
		e = append(e, time.Date(now.Year(), now.Month(), now.Day()+1-30+i, 0, 0, 0, 0, time.Local).Unix())
	}
	reads := readIndexedCalls.Load()
	t1 := time.Now()
	pp, err := b.Pulse(f.agent, "general", 0, e)
	took := time.Since(t1)
	if err != nil || readIndexedCalls.Load() != reads {
		t.Fatalf("pulse: %v, %d decrypts", err, readIndexedCalls.Load()-reads)
	}
	t.Logf("30-day pulse over %d posts: %v, %d counted", n, took, pp.Window.Sent)
	if pp.Window.Sent != n {
		t.Fatalf("the pulse counted %d of %d posts", pp.Window.Sent, n)
	}
	if took > 500*time.Millisecond {
		t.Fatalf("the pulse took %v", took)
	}
}

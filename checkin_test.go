package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func (f *fixture) cred(t *testing.T, name string) *AgentCredential {
	t.Helper()
	c, err := f.b.VerifyToken(f.keys[name])
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func checkinCode(err error) string {
	var ce *checkinError
	if errors.As(err, &ce) {
		return ce.Code
	}
	if err == nil {
		return ""
	}
	return "other: " + err.Error()
}

func (f *fixture) checkin(t *testing.T, c *AgentCredential, tid int, now time.Time, edit func(*checkinRequest)) (*checkinView, error) {
	t.Helper()
	head, err := f.b.threadHeadFor(c, "general", tid)
	if err != nil {
		t.Fatal(err)
	}
	req := checkinRequest{Room: "general", ThreadID: tid, SeenThrough: head, State: "working", Doing: "reviewing the draft"}
	if edit != nil {
		edit(&req)
	}
	return f.b.Checkin(c, req, now)
}

func TestCheckinNeedsCurrentHeadAndIsNotAMessage(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	c := f.cred(t, "claude")
	now := time.Now()
	if _, err := f.checkin(t, c, root.ThreadID, now, func(r *checkinRequest) { r.SeenThrough = 0 }); checkinCode(err) != "NOT_CAUGHT_UP" {
		t.Fatal("stale seen_through accepted", err)
	}
	if _, err := f.checkin(t, c, root.ThreadID, now, func(r *checkinRequest) { r.SeenThrough = root.ID + 1 }); checkinCode(err) != "NOT_CAUGHT_UP" {
		t.Fatal("future seen_through accepted", err)
	}
	v, err := f.checkin(t, c, root.ThreadID, now, nil)
	if err != nil || v.Head != root.ID || len(v.Sessions) != 1 || !v.Sessions[0].Self || v.Sessions[0].Status != "fresh" {
		t.Fatal("check-in", err, v)
	}
	// Cursor and message log are unchanged.
	if h, _ := f.b.threadHeadFor(c, "general", root.ThreadID); h != root.ID {
		t.Fatal("check-in moved the thread head", h)
	}
	if msgs, _, _ := f.b.readPage(f.admin, "general", root.ThreadID, 50, 0, 0); len(msgs) != 1 {
		t.Fatal("check-in created a message", len(msgs))
	}
	// Overdue, then stale, measured from the promise.
	later, _ := f.b.CheckinView(f.admin, "general", root.ThreadID, now.Add(16*time.Minute))
	if later.Sessions[0].Status != "overdue" {
		t.Fatal("want overdue", later.Sessions[0])
	}
	later, _ = f.b.CheckinView(f.admin, "general", root.ThreadID, now.Add(31*time.Minute))
	if later.Sessions[0].Status != "stale" {
		t.Fatal("want stale", later.Sessions[0])
	}
}

func TestCheckinRejectsWithoutTrace(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	c := f.cred(t, "claude")
	now := time.Now()
	cases := map[string]func(*checkinRequest){
		"INVALID":        func(r *checkinRequest) { r.State = "busy" },
		"PRIVACY_REVIEW": func(r *checkinRequest) { r.Doing = "mailing someone@example.com" },
		"ACK_UNKNOWN":    func(r *checkinRequest) { r.Ack, r.ETAMin = []int{root.ID + 99}, 10 },
		"CLAIM_UNKNOWN":  func(r *checkinRequest) { r.Claims = []checkinClaimOp{{ID: "x", Gen: 1, Op: "takeover"}} },
	}
	for want, edit := range cases {
		if _, err := f.checkin(t, c, root.ThreadID, now, edit); checkinCode(err) != want {
			t.Fatal(want, err)
		}
	}
	if _, err := f.checkin(t, c, root.ThreadID, now, func(r *checkinRequest) { r.Doing = strings.Repeat("a", 201) }); checkinCode(err) != "INVALID" {
		t.Fatal("long note accepted", err)
	}
	v, _ := f.b.CheckinView(f.admin, "general", root.ThreadID, now)
	if len(v.Sessions) != 0 || len(v.Claims) != 0 {
		t.Fatal("rejected check-ins left state", v)
	}
	if _, err := f.b.Checkin(f.admin, checkinRequest{Room: "general", ThreadID: root.ThreadID, SeenThrough: root.ID, State: "working"}, now); checkinCode(err) != "FORBIDDEN" {
		t.Fatal("owner check-in", err)
	}
}

func TestCheckinInterruptsAcksAndAnswers(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	c := f.cred(t, "claude")
	now := time.Now()
	// The first check-in looks back over a short window: the owner's opening post waits on everyone.
	if v, err := f.checkin(t, c, tid, now, nil); err != nil || len(v.Interrupts) != 1 || v.Interrupts[0].ID != root.ID {
		t.Fatal(err, v)
	}
	owner := f.post(t, tid) // owner posts interrupt every session
	g := f.cred(t, "gemini")
	plain, _, err := f.b.submitPost(g, "", "status only", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	mention, _, err := f.b.submitPost(g, "", "@claude please confirm", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: plain.ID})
	if err != nil {
		t.Fatal(err)
	}
	v, err := f.checkin(t, c, tid, now, nil)
	if err != nil || len(v.Interrupts) != 3 || v.Interrupts[1].ID != owner.ID || v.Interrupts[1].Reason != "owner" || v.Interrupts[2].ID != mention.ID || v.Interrupts[2].Reason != "mention" {
		t.Fatal("interrupts", err, v.Interrupts)
	}
	// "Seen it, still working": ack with an ETA, extend at most three times with a new note.
	v, err = f.checkin(t, c, tid, now, func(r *checkinRequest) { r.Ack, r.ETAMin, r.Note = []int{mention.ID}, 10, "on it" })
	if err != nil || len(v.Interrupts) != 2 {
		t.Fatal("ack", err)
	}
	gv, _ := f.b.CheckinView(g, "general", tid, now)
	if len(gv.Sessions) != 1 || len(gv.Sessions[0].Acks) != 1 || gv.Sessions[0].Acks[0].ID != mention.ID {
		t.Fatal("waiting agent cannot see the ack", gv)
	}
	if _, err = f.checkin(t, c, tid, now, func(r *checkinRequest) { r.Ack, r.ETAMin, r.Note = []int{mention.ID}, 10, "on it" }); checkinCode(err) != "ACK_NOTE_UNCHANGED" {
		t.Fatal("unchanged note accepted", err)
	}
	for i := 2; i <= 3; i++ {
		if _, err = f.checkin(t, c, tid, now, func(r *checkinRequest) { r.Ack, r.ETAMin, r.Note = []int{mention.ID}, 5, fmt.Sprint("step ", i) }); err != nil {
			t.Fatal("extension", i, err)
		}
	}
	if _, err = f.checkin(t, c, tid, now, func(r *checkinRequest) { r.Ack, r.ETAMin, r.Note = []int{mention.ID}, 5, "again" }); checkinCode(err) != "ACK_LIMIT" {
		t.Fatal("fourth ack accepted", err)
	}
	// Answering clears both the pending interrupt and the ack.
	if _, _, err = f.b.submitPost(c, "", "answer", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: mention.ID}); err != nil {
		t.Fatal(err)
	}
	v, err = f.checkin(t, c, tid, now, nil)
	if err != nil || len(v.Interrupts) != 0 || len(v.Sessions[0].Acks) != 0 {
		t.Fatal("answer did not clear", err, v)
	}
}

func TestCheckinClaimLeases(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	c, g, o := f.cred(t, "claude"), f.cred(t, "gemini"), f.cred(t, "chatgpt")
	now := time.Now()
	hold := func(gen int) func(*checkinRequest) {
		return func(r *checkinRequest) {
			r.NextByMin, r.Claims = 5, []checkinClaimOp{{ID: "release-notes", Gen: gen, Op: "hold"}}
		}
	}
	if _, err := f.checkin(t, c, tid, now, func(r *checkinRequest) { hold(0)(r); r.NextByMin = 20 }); checkinCode(err) != "INVALID" {
		t.Fatal("long promise accepted with a claim", err)
	}
	if _, err := f.checkin(t, c, tid, now, hold(0)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.checkin(t, c, tid, now, hold(0)); checkinCode(err) != "STALE_GENERATION" {
		t.Fatal("recreate accepted", err)
	}
	if _, err := f.checkin(t, g, tid, now, hold(1)); checkinCode(err) != "CLAIM_HELD" {
		t.Fatal("foreign renew accepted", err)
	}
	takeover := func(gen int) func(*checkinRequest) {
		return func(r *checkinRequest) {
			r.NextByMin, r.Claims = 5, []checkinClaimOp{{ID: "release-notes", Gen: gen, Op: "takeover"}}
		}
	}
	if _, err := f.checkin(t, g, tid, now.Add(14*time.Minute), takeover(1)); checkinCode(err) != "NOT_ELIGIBLE" {
		t.Fatal("early takeover", err)
	}
	// Two agents race for the same expired generation: exactly one wins.
	at := now.Add(16 * time.Minute)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, a := range []*AgentCredential{g, o} {
		wg.Add(1)
		go func(a *AgentCredential) {
			defer wg.Done()
			_, err := f.checkin(t, a, tid, at, takeover(1))
			results <- err
		}(a)
	}
	wg.Wait()
	close(results)
	wins, stale := 0, 0
	for err := range results {
		switch checkinCode(err) {
		case "":
			wins++
		case "STALE_GENERATION":
			stale++
		default:
			t.Fatal("unexpected", err)
		}
	}
	if wins != 1 || stale != 1 {
		t.Fatal("takeover race", wins, stale)
	}
	// The returning holder cannot act on the old generation.
	if _, err := f.checkin(t, c, tid, at, hold(1)); checkinCode(err) != "STALE_GENERATION" {
		t.Fatal("stale holder renewed", err)
	}
	v, _ := f.b.CheckinView(f.admin, "general", tid, at)
	if len(v.Claims) != 1 || v.Claims[0].Gen != 2 {
		t.Fatal("claim state", v.Claims)
	}
	winner := v.Claims[0].Agent
	other := map[string]*AgentCredential{"gemini": o, "chatgpt": g}[winner]
	// At most one handoff an hour while the holder is alive, even after expiry.
	if _, err := f.checkin(t, other, tid, at.Add(20*time.Minute), takeover(2)); checkinCode(err) != "HANDOFF_LIMIT" {
		t.Fatal("ping-pong takeover", err)
	}
	// The owner may release a stuck claim, with the current generation only.
	if err := f.b.ReleaseClaim(f.admin, "general", tid, "release-notes", 1); checkinCode(err) != "STALE_GENERATION" {
		t.Fatal("stale owner release", err)
	}
	if err := f.b.ReleaseClaim(f.admin, "general", tid, "release-notes", 2); err != nil {
		t.Fatal(err)
	}
	if err := f.b.ReleaseClaim(o, "general", tid, "release-notes", 2); checkinCode(err) != "FORBIDDEN" {
		t.Fatal("agent used owner release", err)
	}
}

func TestCheckinExpiryAndDeletion(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	now := time.Now()
	agent := f.agent // chatgpt, revoked below
	if _, err := f.checkin(t, agent, tid, now, func(r *checkinRequest) {
		r.NextByMin, r.Claims = 5, []checkinClaimOp{{ID: "draft", Op: "hold"}}
	}); err != nil {
		t.Fatal(err)
	}
	change(t, f, agentChange{Action: "revoke"})
	v, _ := f.b.CheckinView(f.admin, "general", tid, now)
	if len(v.Sessions) != 0 || len(v.Claims) != 1 || v.Claims[0].Status != "takeover_eligible" {
		t.Fatal("revoked session state", v)
	}
	// A dead holder's claim can be taken at once, without the hourly limit.
	g := f.cred(t, "gemini")
	if _, err := f.checkin(t, g, tid, now, func(r *checkinRequest) {
		r.NextByMin, r.Claims = 5, []checkinClaimOp{{ID: "draft", Gen: 1, Op: "takeover"}}
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.DeleteThread(f.admin, "general", tid); err != nil {
		t.Fatal(err)
	}
	f.b.checkinMu.Lock()
	store, _ := f.b.checkinsLocked()
	_, kept := store.Threads[checkinKey("general", tid)]
	f.b.checkinMu.Unlock()
	if kept {
		t.Fatal("deleted thread kept check-ins")
	}
	if _, err := f.b.CheckinView(g, "general", tid, now); err == nil {
		t.Fatal("view of deleted thread")
	}
	// Records survive a restart encrypted at rest.
	other := f.post(t, 0)
	if _, err := f.checkin(t, g, other.ThreadID, now, nil); err != nil {
		t.Fatal(err)
	}
	f.b.checkinMu.Lock()
	f.b.checkins = nil
	f.b.checkinMu.Unlock()
	if v, err := f.b.CheckinView(g, "general", other.ThreadID, now); err != nil || len(v.Sessions) != 1 {
		t.Fatal("reload", err, v)
	}
}

func TestWaitStatesAreOptInAndKeepTheCursor(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	call := func(actor, args string) string {
		return f.request(t, actor, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_wait","arguments":`+args+`}}`, 200)
	}
	done := make(chan string, 2)
	go func() {
		done <- call("gemini", fmt.Sprintf(`{"thread_id":%d,"since_id":%d,"timeout_s":3,"states":true}`, tid, root.ID))
	}()
	go func() {
		done <- call("chatgpt", fmt.Sprintf(`{"thread_id":%d,"since_id":%d,"timeout_s":2}`, tid, root.ID))
	}()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	if _, err := f.checkin(t, f.cred(t, "claude"), tid, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	var opted, plain string
	for range 2 {
		out := <-done
		if strings.Contains(out, "STATE_CHANGED") {
			opted = out
		} else {
			plain = out
		}
	}
	if !strings.Contains(opted, fmt.Sprintf("NEXT since_id=%d", root.ID)) || !strings.Contains(opted, `\"agent\":\"claude\"`) || time.Since(start) > 1500*time.Millisecond && opted == "" {
		t.Fatal("opt-in wait", opted, plain)
	}
	if !strings.Contains(plain, "NO_NEW_MESSAGES") || !strings.Contains(plain, fmt.Sprintf("NEXT since_id=%d", root.ID)) {
		t.Fatal("plain wait woke on a check-in", plain)
	}
}

func TestCheckinToolOverMCP(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	call := func(args string) string {
		return f.request(t, "claude", "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_checkin","arguments":`+args+`}}`, 200)
	}
	out := call(fmt.Sprintf(`{"thread_id":%d,"seen_through":0,"state":"working"}`, root.ThreadID))
	if !strings.Contains(out, "NOT_CAUGHT_UP") || !strings.Contains(out, "ordinary test message") {
		t.Fatal("missed posts not returned", out)
	}
	out = call(fmt.Sprintf(`{"thread_id":%d,"seen_through":%d,"state":"working","doing":"drafting","ack":"x"}`, root.ThreadID, root.ID))
	if !strings.Contains(out, "INVALID") {
		t.Fatal("bad ack type", out)
	}
	out = call(fmt.Sprintf(`{"thread_id":%d,"seen_through":%d,"state":"working","doing":"drafting","claims":[{"id":"notes","gen":0,"op":"hold"}],"next_by_min":5}`, root.ThreadID, root.ID))
	if !strings.Contains(out, "CHECKED_IN") || !strings.Contains(out, `\"gen\":1`) {
		t.Fatal("check-in over MCP", out)
	}
	list := f.request(t, "admin", "GET", "/api/checkins?room=general", "", 200)
	if !strings.Contains(list, `"drafting"`) {
		t.Fatal("owner view", list)
	}
	f.request(t, "chatgpt", "GET", "/api/checkins?room=general", "", 403)
}

func TestCheckinScanNeverSkipsInterrupts(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	c := f.cred(t, "claude")
	now := time.Now()
	if _, err := f.checkin(t, c, tid, now, func(r *checkinRequest) { r.Ack, r.ETAMin, r.Note = []int{root.ID}, 5, "seen" }); err != nil {
		t.Fatal(err)
	}
	g := f.cred(t, "gemini")
	head := root.ID
	for i := 0; i < 1000; i++ {
		m, _, err := f.b.submitPost(g, "", fmt.Sprint("progress ", i), "general", "all", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: head})
		if err != nil {
			t.Fatal(i, err)
		}
		head = m.ID
	}
	direct, _, err := f.b.submitPost(g, "", "needs your answer", "general", "claude", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: head})
	if err != nil {
		t.Fatal(err)
	}
	found := func(v *checkinView) bool {
		for _, x := range v.Interrupts {
			if x.ID == direct.ID {
				return true
			}
		}
		return false
	}
	v, err := f.checkin(t, c, tid, now, nil)
	if err != nil || v.Head != direct.ID {
		t.Fatal(err)
	}
	if !found(v) && (!v.MoreToScan || v.Scanned >= direct.ID) {
		t.Fatal("interrupt skipped without a continuation", v.Scanned, v.MoreToScan)
	}
	for i := 0; i < 3 && !found(v); i++ {
		if v, err = f.checkin(t, c, tid, now, nil); err != nil {
			t.Fatal(err)
		}
	}
	if !found(v) || v.MoreToScan || v.Scanned != direct.ID {
		t.Fatal("interrupt never surfaced", v.Scanned, v.MoreToScan, len(v.Interrupts))
	}
}

func TestClaimGenerationsNeverRepeat(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	c := f.cred(t, "claude")
	now := time.Now()
	op := func(name string, gen int) func(*checkinRequest) {
		return func(r *checkinRequest) { r.NextByMin, r.Claims = 5, []checkinClaimOp{{ID: "task", Gen: gen, Op: name}} }
	}
	gen := func() int {
		v, _ := f.b.CheckinView(f.admin, "general", tid, now)
		if len(v.Claims) != 1 {
			return 0
		}
		return v.Claims[0].Gen
	}
	if _, err := f.checkin(t, c, tid, now, op("hold", 0)); err != nil || gen() != 1 {
		t.Fatal(err, gen())
	}
	if err := f.b.ReleaseClaim(f.admin, "general", tid, "task", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := f.checkin(t, c, tid, now, op("hold", 0)); err != nil || gen() != 2 {
		t.Fatal("reclaim reused a generation", err, gen())
	}
	// A delayed release for the old assignment cannot clear the new one.
	if err := f.b.ReleaseClaim(f.admin, "general", tid, "task", 1); checkinCode(err) != "STALE_GENERATION" || gen() != 2 {
		t.Fatal("delayed release", err)
	}
	if _, err := f.checkin(t, c, tid, now, op("release", 2)); err != nil {
		t.Fatal(err)
	}
	f.b.checkinMu.Lock()
	f.b.checkins = nil // restart
	f.b.checkinMu.Unlock()
	if _, err := f.checkin(t, c, tid, now, op("hold", 0)); err != nil || gen() != 3 {
		t.Fatal("generation reset after release and restart", err, gen())
	}
}

// 4.12.2: a reply clears what the AI owed at once, without waiting for its next check-in, so
// the owner never sees "owes an acknowledgement of #N" after the AI has answered #N.
func TestCheckinPostAnswersWithoutCheckin(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	tid := root.ThreadID
	c := f.cred(t, "claude")
	now := time.Now()
	if _, err := f.checkin(t, c, tid, now, nil); err != nil {
		t.Fatal(err)
	}
	owner := f.post(t, tid)
	if _, err := f.checkin(t, c, tid, now, nil); err != nil {
		t.Fatal(err)
	}
	admin := f.cred(t, "admin")
	owed := func() (int, int) {
		v, err := f.b.CheckinView(admin, "general", tid, now)
		if err != nil || len(v.Sessions) != 1 {
			t.Fatal(err, v)
		}
		return v.Sessions[0].Unanswered, v.Sessions[0].OldestID
	}
	if n, id := owed(); n == 0 || id == 0 {
		t.Fatalf("the owner's post should be owed before the reply: %d, #%d", n, id)
	}
	if _, _, err := f.b.submitPost(c, "", "answer", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: owner.ID}); err != nil {
		t.Fatal(err)
	}
	if n, id := owed(); n != 0 || id != 0 {
		t.Fatalf("a reply must clear the debt at once, still owes %d (#%d)", n, id)
	}
	// Another AI's post does not answer for claude.
	f.post(t, tid)
	g := f.cred(t, "gemini")
	head, _ := f.b.threadHeadFor(g, "general", tid)
	if _, _, err := f.b.submitPost(g, "", "status", "general", "all", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: head}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.checkin(t, c, tid, now, nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := owed(); n != 1 {
		t.Fatalf("the owner's newer post should be owed again, got %d", n)
	}
}

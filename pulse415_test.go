package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 4.15.0 stage 4 (#476, #479, #482): the Pulse Strip's server counts and its browser rules.

// putAt appends a post with a given time, like put415.
func putAt(t *testing.T, b *Board, m Message, at time.Time) Message {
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
		m.CreatedAt = at.UTC().Format(time.RFC3339)
		if at.IsZero() {
			m.CreatedAt = "not a time"
		}
		m.Verified = true
		return b.appendMessageUnlocked(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A fixed server clock for the pulse: 2026-12-20 12:00:30 UTC.
func pulseClock(t *testing.T) time.Time {
	now := time.Date(2026, 12, 20, 12, 0, 30, 0, time.UTC)
	old := pulseNow
	pulseNow = func() time.Time { return now }
	t.Cleanup(func() { pulseNow = old })
	return now
}

func hourEdges(now time.Time, n int) string {
	end := now.Truncate(time.Hour).Add(time.Hour)
	var parts []string
	for i := n; i >= 0; i-- {
		parts = append(parts, strconv.FormatInt(end.Add(-time.Duration(i)*time.Hour).Unix(), 10))
	}
	return strings.Join(parts, ",")
}

type pulseResp struct {
	OK    bool      `json:"ok"`
	Pulse pulsePage `json:"pulse"`
	Code  string    `json:"code"`
	Key   string    `json:"visibility_key"`
}

func getPulse(t *testing.T, f *fixture, actor, query string, status int) (pulseResp, map[string]any) {
	t.Helper()
	raw := f.request(t, actor, "GET", "/api/pulse?"+query, "", status)
	var p pulseResp
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(raw), &m)
	return p, m
}

func TestPulse415CountsAndVisibility(t *testing.T) {
	now := pulseClock(t)
	f := setup(t)
	b := f.b
	h := func(n float64) time.Time { return now.Add(-time.Duration(n * float64(time.Hour))) }
	root := putAt(t, b, Message{Sender: "admin", Content: "root", ThreadTopic: "Open"}, h(5))
	putAt(t, b, Message{Sender: "gemini", ThreadID: root.ID, Content: "reply"}, h(5))
	secret := putAt(t, b, Message{Sender: "claude", Content: "secret", ThreadTopic: "Private"}, h(2))
	if _, err := b.SetThreadACL(f.admin, secret.ThreadID, []string{"claude"}); err != nil {
		t.Fatal(err)
	}
	putAt(t, b, Message{Sender: "gemini", ThreadID: root.ID, Status: "blocked", Reasons: []string{"PII: Email Address", "Secret: API Key / Private Key"}, Content: "x"}, h(1))
	putAt(t, b, Message{Sender: "gemini", ThreadID: root.ID, Status: "blocked", Reasons: []string{"Human Mid-Stream Stop"}, Content: "y"}, h(1))
	putAt(t, b, Message{Room: "elsewhere", Sender: "gemini", Content: "other topic"}, h(1))
	// Clock order is not ID order: an old time and an unparsable time sit between newer posts,
	// and must hide neither (#478.2).
	putAt(t, b, Message{Sender: "gemini", ThreadID: root.ID, Content: "old clock"}, now.Add(-40*24*time.Hour))
	putAt(t, b, Message{Sender: "gemini", ThreadID: root.ID, Content: "no clock"}, time.Time{})
	late := putAt(t, b, Message{Sender: "chatgpt", Content: "new thread", ThreadTopic: "Late"}, now.Add(-58*time.Minute))
	// After the server's now: not counted yet.
	putAt(t, b, Message{Sender: "chatgpt", ThreadID: late.ID, Content: "future"}, now.Add(10*time.Minute))
	q := "edges=" + hourEdges(now, 24)

	before := readIndexedCalls.Load()
	agent, raw := getPulse(t, f, "chatgpt", q, 200)
	owner, _ := getPulse(t, f, "admin", q, 200)
	if readIndexedCalls.Load() != before {
		t.Fatalf("the pulse decrypted %d posts", readIndexedCalls.Load()-before)
	}
	// Agent: root + reply (5 h ago), the late post (58 min ago, in the 11:00 bucket). Not the
	// hidden thread, the stopped posts, the other topic, the old, unparsable or future posts.
	sent := func(p pulseResp) (n int, byStart map[int64]int) {
		byStart = map[int64]int{}
		for _, b := range p.Pulse.Buckets {
			n += b.Sent
			byStart[b.Start] += b.Sent
		}
		return
	}
	if n, by := sent(agent); n != 3 || by[now.Truncate(time.Hour).Add(-5*time.Hour).Unix()] != 2 || by[now.Truncate(time.Hour).Add(-time.Hour).Unix()] != 1 {
		t.Fatalf("agent buckets: %d %v", n, by)
	}
	if agent.Pulse.Window.Sent != 3 || agent.Pulse.Window.Threads != 2 || agent.Pulse.Last60 != 1 {
		t.Fatalf("agent totals: %+v last60 %d", agent.Pulse.Window, agent.Pulse.Last60)
	}
	// Absent, not zero, for agents (#476, #479.4).
	js, _ := json.Marshal(raw)
	if strings.Contains(string(js), "stopped") || strings.Contains(string(js), "reason") {
		t.Fatalf("agent sees stopped keys: %s", js)
	}
	// Owner: the hidden thread too, and the stopped posts, counted once each with their reasons.
	if n, _ := sent(owner); n != 4 || owner.Pulse.Window.Threads != 3 || owner.Pulse.Window.Stopped == nil || *owner.Pulse.Window.Stopped != 2 {
		t.Fatalf("owner totals: %d %+v", n, owner.Pulse.Window)
	}
	r := owner.Pulse.Reasons
	if r["pii"] != 1 || r["secret"] != 1 || r["human"] != 1 || r["acl"] != 0 {
		t.Fatalf("owner reasons: %v", r)
	}
	for _, b := range owner.Pulse.Buckets {
		if b.Stopped == nil {
			t.Fatal("owner bucket without stopped")
		}
	}
	// Distinct threads over the window are not the sum of buckets.
	twoBuckets := putAt(t, b, Message{Sender: "gemini", ThreadID: root.ID, Content: "again"}, h(3))
	_ = twoBuckets
	agent, _ = getPulse(t, f, "chatgpt", q, 200)
	if agent.Pulse.Window.Threads != 2 {
		t.Fatalf("window threads: %d", agent.Pulse.Window.Threads)
	}
	// One thread: its access rule, and 404 for a thread that is not there.
	if p, _ := getPulse(t, f, "chatgpt", q+"&thread_id="+strconv.Itoa(root.ID), 200); p.Pulse.Window.Sent != 3 {
		t.Fatalf("thread scope: %+v", p.Pulse.Window)
	}
	getPulse(t, f, "chatgpt", q+"&thread_id="+strconv.Itoa(secret.ThreadID), 403)
	getPulse(t, f, "chatgpt", q+"&thread_id=99999", 404)
	// Parity with search's visibility: the same posts in the window, by the shared predicate.
	sr := f.request(t, "chatgpt", "POST", "/api/search", fmt.Sprintf(`{"after":%q,"before":%q,"limit":100}`,
		now.Truncate(time.Hour).Add(-23*time.Hour).Format(time.RFC3339), now.Format(time.RFC3339)), 200)
	var page struct{ Messages []Message }
	_ = json.Unmarshal([]byte(sr), &page)
	if len(page.Messages) != agent.Pulse.Window.Sent {
		t.Fatalf("search in window found %d, pulse counted %d", len(page.Messages), agent.Pulse.Window.Sent)
	}
	// A deleted thread stops counting; an older thread stays (#478.2).
	if _, err := b.DeleteThread(f.admin, "general", late.ID); err != nil {
		t.Fatal(err)
	}
	if p, _ := getPulse(t, f, "chatgpt", q, 200); p.Pulse.Window.Sent != 3 || p.Pulse.Window.Threads != 1 || p.Pulse.Last60 != 0 {
		t.Fatalf("after delete: %+v last60 %d", p.Pulse.Window, p.Pulse.Last60)
	}
}

func TestPulse415Edges(t *testing.T) {
	now := pulseClock(t)
	f := setup(t)
	n := now.Unix()
	bad := []string{
		"edges=",
		"edges=1,2",
		"edges=a,b,c",
		fmt.Sprintf("edges=%d,%d,%d", n-7200, n-3600, n-3600),          // not increasing
		fmt.Sprintf("edges=%d,%d,%d", n-7200, n-7170, n+3600),          // a 30 s bucket
		fmt.Sprintf("edges=%d,%d,%d", n-27*3600, n-3600, n+3600),       // a 25 h+ bucket
		fmt.Sprintf("edges=%d,%d,%d", n-3600, n, n+3600) + "&x=1",      // unknown parameter
		fmt.Sprintf("edges=%d,%d,%d", n, n+3600, n+7200),               // last bucket not started
		fmt.Sprintf("edges=%d,%d,%d", n-7200, n-3600, n),               // window already ended
		fmt.Sprintf("edges=%d,%d,%d&thread_id=-1", n-7200, n-60, n+60), // bad thread
	}
	for _, q := range bad {
		_, m := getPulse(t, f, "chatgpt", q, 400)
		if m["code"] != "INVALID_PULSE" || m["server_now"] == nil {
			t.Fatalf("%s: %v", q, m)
		}
	}
	f.request(t, "chatgpt", "POST", "/api/pulse?edges="+hourEdges(now, 24), "", 405)
	// The full scheduled last edge is accepted at noon and just after midnight on normal, 23 h and
	// 25 h days (#481, #482): day edges are local midnights, so gaps are 23-25 h.
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Skip("no zone data")
	}
	for _, day := range []time.Time{time.Date(2026, 12, 20, 0, 0, 0, 0, la), time.Date(2026, 3, 8, 0, 0, 0, 0, la), time.Date(2026, 11, 1, 0, 0, 0, 0, la)} {
		for _, at := range []time.Time{day.Add(12 * time.Hour), day.Add(15 * time.Second)} {
			for _, n := range []int{7, 30} {
				var e []int64
				y, m, d := at.Date()
				for i := 0; i <= n; i++ {
					e = append(e, time.Date(y, m, d+1-n+i, 0, 0, 0, 0, la).Unix())
				}
				var parts []string
				for _, v := range e {
					parts = append(parts, strconv.FormatInt(v, 10))
				}
				if _, err := parsePulseEdges(strings.Join(parts, ","), at.Unix()); err != nil {
					t.Fatalf("%s %dd: %v", at, n, err)
				}
			}
		}
	}
	// Last 60 min is a true hour even when the aligned 5-minute buckets cover 55 minutes (#481).
	b := f.b
	putAt(t, b, Message{Sender: "gemini", Content: "58 min ago"}, now.Add(-58*time.Minute))
	end := now.Truncate(5 * time.Minute).Add(5 * time.Minute)
	var parts []string
	for i := 12; i >= 0; i-- {
		parts = append(parts, strconv.FormatInt(end.Add(-time.Duration(i)*5*time.Minute).Unix(), 10))
	}
	p, _ := getPulse(t, f, "chatgpt", "edges="+strings.Join(parts, ","), 200)
	if p.Pulse.Last60 != 1 || p.Pulse.Window.Sent != 0 {
		t.Fatalf("55-minute window: last60 %d window %+v", p.Pulse.Last60, p.Pulse.Window)
	}
	// A post exactly at an edge counts in the bucket that starts there.
	putAt(t, b, Message{Sender: "gemini", Content: "on the edge"}, end.Add(-5*time.Minute))
	p, _ = getPulse(t, f, "chatgpt", "edges="+strings.Join(parts, ","), 200)
	if last := p.Pulse.Buckets[len(p.Pulse.Buckets)-1]; last.Sent != 1 {
		t.Fatalf("edge post: %+v", p.Pulse.Buckets)
	}
}

func TestPulse415HoldMaskAndRestart(t *testing.T) {
	cases := []struct {
		reasons []string
		want    uint8
	}{
		{[]string{"Secret: Database URI"}, holdSecret},
		{[]string{"PII: Phone Number", "Private Link: Google Drive/Docs"}, holdPII | holdLink},
		{[]string{"Exfiltration Prompt: Cross-Agent Private Data Pull"}, holdExfil},
		{[]string{"Cloud Resource: GCS Bucket URI"}, holdLink},
		{[]string{"Protected Term: x"}, holdTerm},
		{[]string{"Human Mid-Stream Stop", "Sender Frozen: gemini"}, holdHuman},
		{[]string{"Human Blocked & Wiped"}, holdHuman},
		{[]string{"Key Destroyed & Ciphertext Revoked"}, holdHuman},
		{[]string{"ACL Denied: x barred from #general / Thread #1"}, holdACL},
		{[]string{"Strict Airlock Mode: All agent posts require human click"}, holdOther},
		{nil, holdOther},
	}
	for _, c := range cases {
		if got := holdMask(Message{Status: "blocked", Reasons: c.reasons}); got != c.want {
			t.Errorf("%v: %08b want %08b", c.reasons, got, c.want)
		}
	}
	if holdMask(Message{Status: "released", Reasons: []string{"PII: Email Address"}}) != 0 {
		t.Error("a released post has no hold bits")
	}
	// Group maxima are rebuilt from headers on restart, from checkpoints or the log (#479.2).
	now := pulseClock(t)
	f := setup(t)
	for i := 0; i < indexGroup*2+5; i++ {
		at := now.Add(-time.Duration(i) * time.Minute)
		if i == indexGroup+3 {
			at = now.Add(-30 * 24 * time.Hour) // one old clock inside a recent group
		}
		putAt(t, f.b, Message{Sender: "gemini", Content: "p"}, at)
	}
	q := "edges=" + hourEdges(now, 24)
	want, _ := getPulse(t, f, "chatgpt", q, 200)
	f.b.index = nil
	got, _ := getPulse(t, f, "chatgpt", q, 200)
	if want.Pulse.Window.Sent != indexGroup*2+4 || got.Pulse.Window.Sent != want.Pulse.Window.Sent {
		t.Fatalf("restart: %d then %d", want.Pulse.Window.Sent, got.Pulse.Window.Sent)
	}
	ix := f.b.index
	if ix == nil || len(ix.groupMax) != 3 || ix.groupMax[0] != now.Unix() {
		t.Fatalf("group maxima: %v", ix)
	}
}

func TestSearch415TimeWindow(t *testing.T) {
	now := pulseClock(t)
	f := setup(t)
	b := f.b
	a := putAt(t, b, Message{Sender: "gemini", Content: "in window"}, now.Add(-90*time.Minute))
	putAt(t, b, Message{Sender: "gemini", Content: "too old"}, now.Add(-3*time.Hour))
	edge := putAt(t, b, Message{Sender: "gemini", Content: "at before"}, now.Add(-time.Hour))
	putAt(t, b, Message{Sender: "gemini", Content: "no clock"}, time.Time{})
	win := fmt.Sprintf(`"after":%q,"before":%q`, now.Add(-2*time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339))
	before := readIndexedCalls.Load()
	raw := f.request(t, "chatgpt", "POST", "/api/search", "{"+win+"}", 200)
	if readIndexedCalls.Load()-before != 1 {
		t.Fatalf("time filter decrypted %d posts, want only the match", readIndexedCalls.Load()-before)
	}
	var page struct{ Messages []Message }
	_ = json.Unmarshal([]byte(raw), &page)
	if len(page.Messages) != 1 || page.Messages[0].ID != a.ID {
		t.Fatalf("window: %+v", page.Messages)
	}
	raw = f.request(t, "chatgpt", "POST", "/api/search", fmt.Sprintf(`{"after":%q}`, now.Add(-time.Hour).Format(time.RFC3339)), 200)
	_ = json.Unmarshal([]byte(raw), &page)
	if len(page.Messages) != 1 || page.Messages[0].ID != edge.ID {
		t.Fatalf("after alone: %+v", page.Messages)
	}
	for _, body := range []string{`{"after":"yesterday"}`, fmt.Sprintf(`{"after":%q,"before":%q}`, now.Format(time.RFC3339), now.Format(time.RFC3339))} {
		f.request(t, "chatgpt", "POST", "/api/search", body, 400)
	}
	mcp := f.request(t, "chatgpt", "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_search","arguments":{%s}}}`, win), 200)
	if !strings.Contains(mcp, "in window") || strings.Contains(mcp, "too old") || strings.Contains(mcp, "at before") {
		t.Fatalf("board_search window: %s", mcp)
	}
}

// The selected current bucket matches what the pulse counted: posts at now-10 s and now, not one
// dated now+10 s; and a post at the bucket start is in, at its end is out (#488.2).
func TestPulse415SelectionParity(t *testing.T) {
	now := pulseClock(t)
	f := setup(t)
	b := f.b
	start := now.Truncate(time.Hour)
	putAt(t, b, Message{Sender: "gemini", Content: "at start"}, start)
	putAt(t, b, Message{Sender: "gemini", Content: "before now"}, now.Add(-10*time.Second))
	putAt(t, b, Message{Sender: "gemini", Content: "at now"}, now)
	putAt(t, b, Message{Sender: "gemini", Content: "ahead"}, now.Add(10*time.Second))
	putAt(t, b, Message{Sender: "gemini", Content: "previous bucket"}, start.Add(-time.Second))
	p, _ := getPulse(t, f, "chatgpt", "edges="+hourEdges(now, 24), 200)
	cur := p.Pulse.Buckets[len(p.Pulse.Buckets)-1]
	if cur.Sent != 3 {
		t.Fatalf("current bucket counted %d", cur.Sent)
	}
	// The browser's selection: [start, min(end, now+1 s)).
	until := min(cur.End, now.Unix()+1)
	raw := f.request(t, "chatgpt", "POST", "/api/search", fmt.Sprintf(`{"after":%q,"before":%q}`,
		time.Unix(cur.Start, 0).UTC().Format(time.RFC3339), time.Unix(until, 0).UTC().Format(time.RFC3339)), 200)
	var page struct{ Messages []Message }
	_ = json.Unmarshal([]byte(raw), &page)
	if len(page.Messages) != cur.Sent || strings.Contains(raw, "ahead") || strings.Contains(raw, "previous bucket") {
		t.Fatalf("selection found %d, pulse counted %d: %s", len(page.Messages), cur.Sent, raw)
	}
}

// Fractional bounds round up to whole seconds; a bound at the epoch is a bound, not "none" (#488.3).
func TestSearch415Bounds(t *testing.T) {
	now := pulseClock(t)
	f := setup(t)
	at := putAt(t, f.b, Message{Sender: "gemini", Content: "alpha at 30"}, now)
	frac := now.Add(500 * time.Millisecond).Format(time.RFC3339Nano)
	count := func(body string) int {
		raw := f.request(t, "chatgpt", "POST", "/api/search", body, 200)
		var page struct{ Messages []Message }
		_ = json.Unmarshal([]byte(raw), &page)
		return len(page.Messages)
	}
	if n := count(fmt.Sprintf(`{"after":%q}`, frac)); n != 0 {
		t.Fatalf("after %s kept the post at %s", frac, at.CreatedAt)
	}
	if n := count(fmt.Sprintf(`{"before":%q}`, frac)); n != 1 {
		t.Fatalf("before %s dropped the post at %s", frac, at.CreatedAt)
	}
	if n := count(`{"q":"alpha","before":"1970-01-01T00:00:00Z"}`); n != 0 {
		t.Fatalf("before the epoch returned %d", n)
	}
	if n := count(`{"q":"alpha","after":"1970-01-01T00:00:00Z"}`); n != 1 {
		t.Fatalf("after the epoch returned %d", n)
	}
}

// Browser rules, run in Node on the exact served script, in a daylight-saving zone.
func TestPulse415RulesInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	page := buildDashboardHTML("https://example.org", "", "")
	block := func(name string) string {
		i, j := strings.Index(page, "/*"+name+"-BEGIN*/"), strings.Index(page, "/*"+name+"-END*/")
		if i < 0 || j < i {
			t.Fatalf("%s block missing", name)
		}
		return page[i:j]
	}
	script := block("PULSE415") + block("UX412") + `
const P=PULSE415, out={};
const L=(y,mo,d,h,mi,s)=>new Date(y,mo-1,d,h||0,mi||0,s||0).getTime();
const gaps=e=>e.slice(1).map((v,i)=>(v-e[i])/3600);
// 7d and 30d at noon and 15 s after midnight on normal, 23 h and 25 h days (#481, #483).
const days=[[2026,12,20],[2026,3,8],[2026,11,1]];
out.day=days.map(([y,m,d])=>[L(y,m,d,12),L(y,m,d,0,0,15)].map(now=>["7d","30d"].map(w=>{
  const e=P.edges(w,now), n=e.length-1;
  return [n, e[n-1]*1000<=now && e[n]*1000>now, Math.min(...gaps(e)), Math.max(...gaps(e))].join(":");
}).join(",")).join(";")).join("|");
// The 25 h day's own bucket, the 23 h day's own bucket.
const e25=P.edges("7d",L(2026,11,1,12)), e23=P.edges("7d",L(2026,3,8,12));
out.dst=[(e25[7]-e25[6])/3600,(e23[7]-e23[6])/3600].join(",");
// Hourly across the repeated hour: 24 buckets of exactly one hour, the last one started.
const h=P.edges("24h",L(2026,11,1,1,30));
out.hour=[h.length-1,Math.min(...gaps(h)),Math.max(...gaps(h)),h[23]*1000<=L(2026,11,1,1,30)].join(",");
// The second 01:30 on 2026-11-01 (PST, 09:30 UTC): the last bucket holds now, and the two 01:00
// hours read apart by their offsets (#488.1).
const rep=Date.UTC(2026,10,1,9,30), hr=P.edges("24h",rep), nb=hr.length-1;
out.repeated=[hr[nb-1]*1000<=rep && rep<hr[nb]*1000, new Date(hr[nb-1]*1000).getUTCHours(),
  P.label("24h",{start:hr[nb-2],end:hr[nb-1]}), P.label("24h",{start:hr[nb-1],end:hr[nb]}), P.label("24h",{start:hr[nb-6],end:hr[nb-5]})].join("|");
const first=Date.UTC(2026,10,1,8,30), hf=P.edges("24h",first);
out.repeatedFirst=[hf[24]*1000>first && hf[23]*1000<=first, new Date(hf[23]*1000).getUTCHours()].join(",");
const f=P.edges("1h",L(2026,12,20,9,7,20));
out.five=[f.length-1,(f[12]-f[11]),new Date(f[12]*1000).getMinutes()].join(",");
// A request crossing rollover: stale once the last edge passes, and fresh edges move on.
const e1=P.edges("24h",L(2026,12,20,9,59,59)), e2=P.edges("24h",L(2026,12,20,10,0,1));
out.rollover=[P.stale(e1,L(2026,12,20,9,59,59)),P.stale(e1,L(2026,12,20,10,0,1)),e2[24]-e1[24],P.stale(e2,L(2026,12,20,10,0,1))].join(",");
out.unknownWin=P.win("2y")+","+P.win("7d");
const b={start:L(2026,12,20,14)/1000,end:L(2026,12,20,15)/1000,sent:2,threads:1};
out.label=P.label("24h",b)+"|"+P.label("7d",{start:L(2026,12,20)/1000,end:L(2026,12,21)/1000});
out.ariaAgent=P.aria("24h",b,b.end+1);
out.ariaOwner=P.aria("24h",Object.assign({stopped:1},b),b.start+60);
out.ticks=P.ticks("24h",Array.from({length:24},(_,i)=>({start:L(2026,12,20,i)/1000}))).filter(Boolean).length;
out.summary=P.summary({last_60m_sent:1,window:{threads:3}});
out.dur=[P.dur(null),P.dur(180000),P.dur(5400000),P.dur(2*86400000)].join(",");
// Request times (#478.3): asked at 1, restated at 2, reminded at 3, answered at 4: one 3-minute sample.
const M=60000,t0=L(2026,12,20,4,0),known=["chatgpt-3","gemini-1","claude-1"];
const m=(id,sender,content,min)=>({id,tid:1,sender,content,createdMs:t0+min*M});
const msgs=[m(1,"claude-1","EXPECTED\n- @chatgpt-3 review the pills",1),
  m(2,"claude-1","EXPECTED\n- @chatgpt-3 review the pills again",2),
  m(3,"claude-1","Reminder: @chatgpt-3 still need your review of #2",3),
  m(4,"chatgpt-3","AGREE on #2.",4),
  m(5,"admin","EXPECTED\n- @gemini-1 check the build",5),
  m(6,"gemini-1","EXPECTED\n- @chatgpt-3 look at the copy",6)];
const r=UX412.requests(msgs,{known,now:t0+20*M,done:new Set()});
const s=r.stats;
out.stats=[s.all.open,s.all.closed,s.all.n,s.all.p50Ms/M,s.all.oldestOpenMs/M].join(",");
out.byChatgpt=[s.by["chatgpt-3"].closed,s.by["chatgpt-3"].n,s.by["chatgpt-3"].p50Ms/M,s.by["chatgpt-3"].open].join(",");
out.byGemini=[s.by["gemini-1"].open,s.by["gemini-1"].n,s.by["gemini-1"].p50Ms,s.by["gemini-1"].oldestOpenMs/M].join(",");
// Manually done before the answer: not a sample.
const key=r.closed[0].key;
out.manual=UX412.requests(msgs,{known,now:t0+20*M,done:new Set([key])}).stats.all.n;
// An answer stamped before its request (a clock error) is not a sample.
const skew=[m(1,"claude-1","EXPECTED\n- @chatgpt-3 review",10),m(2,"chatgpt-3","AGREE on #1.",4)];
out.skew=UX412.requests(skew,{known,now:t0+20*M,done:new Set()}).stats.all.n;
// An open request with no parsable time shows no age (#487 note).
out.noAge=String(UX412.requests([{id:1,tid:1,sender:"claude-1",content:"EXPECTED\n- @chatgpt-3 review",createdMs:0}],{known,now:t0,done:new Set()}).stats.all.oldestOpenMs);
console.log(JSON.stringify(out));`
	cmd := exec.Command(node, "-e", script)
	cmd.Env = append(os.Environ(), "TZ=America/Los_Angeles")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	want := map[string]any{
		"day":           "7:true:24:24,30:true:24:24;7:true:24:24,30:true:24:24|7:true:23:24,30:true:23:24;7:true:23:24,30:true:23:24|7:true:24:25,30:true:24:25;7:true:24:25,30:true:24:25",
		"dst":           "25,23",
		"hour":          "24,1,1,true",
		"five":          "12,300,10",
		"repeated":      "true|9|01:00\u201301:00 UTC\u22127|01:00\u201302:00 UTC\u22128|21:00\u201322:00",
		"repeatedFirst": "true,8",
		"rollover":      "false,true,3600,false",
		"unknownWin":    "24h,7d",
		"label":         "14:00–15:00|Sun 20 Dec",
		"ariaAgent":     "14:00–15:00: 2 posts sent, 1 active thread",
		"ariaOwner":     "14:00–15:00 (so far): 2 posts sent, 1 post stopped, 1 active thread",
		"ticks":         float64(6),
		"summary":       "1 post in the last 60 min · 3 active threads in this window",
		"dur":           "—,3 min,1.5 h,2 d",
		"stats":         "2,1,1,3,15",
		"byChatgpt":     "1,1,3,1",
		"byGemini":      "1,0,,15",
		"manual":        float64(0),
		"skew":          float64(0),
		"noAge":         "null",
	}
	for k, w := range want {
		if fmt.Sprint(got[k]) != fmt.Sprint(w) {
			t.Errorf("%s: got %v want %v", k, got[k], w)
		}
	}
}

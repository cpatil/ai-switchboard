package main

import (
	"encoding/json"
	"math"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 4.12.0 dashboard: one set of names, one slim bar, a + composer, previews and open requests.

func dashboardParts(t *testing.T, page string) (markup, script string) {
	t.Helper()
	i := strings.Index(page, "/*UX412-BEGIN*/")
	if i < 0 {
		t.Fatal("4.12 block missing")
	}
	a := strings.LastIndex(page[:i], "<script")
	b := strings.Index(page[i:], "</script>")
	if a < 0 || b < 0 {
		t.Fatal("dashboard script not found")
	}
	markup = regexp.MustCompile(`(?s)<style>.*?</style>`).ReplaceAllString(page[:a], "")
	return markup, page[a : i+b]
}

// The UI says space, room, conversation and message. API names (thread_id) are unchanged,
// so only words a reader sees are checked: markup text, titles, labels and sentence-like strings.
func TestUX412NamesAreConsistent(t *testing.T) {
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	markup, script := dashboardParts(t, page)
	// 4.15.0 (#389): the owner's words are Topic, Thread and Post. Room, conversation and message
	// are wire names only and never appear in what people read.
	old := regexp.MustCompile(`(?i)\b(rooms?|conversations?|messages?|messaged|workspaces?)\b`)
	text := regexp.MustCompile(`<[^>]+>`).ReplaceAllString(markup, " ")
	attrs := regexp.MustCompile(`(?:title|aria-label|placeholder)="([^"]*)"`).FindAllStringSubmatch(markup, -1)
	seen := []string{}
	for _, m := range old.FindAllString(text, -1) {
		seen = append(seen, "text: "+m)
	}
	for _, a := range attrs {
		if old.MatchString(a[1]) {
			seen = append(seen, "attribute: "+a[1])
		}
	}
	sentence := regexp.MustCompile(`[A-Za-z]+ [A-Za-z]+ `)
	for _, l := range regexp.MustCompile(`"((?:[^"\\\n]|\\.)*)"`).FindAllStringSubmatch(script, -1) {
		s := regexp.MustCompile(`<[^>]+>`).ReplaceAllString(l[1], " ") // markup built in script: check its text only
		// Tool calls and parameters agents type keep their wire names: board_context(room, ...), room="x".
		s = regexp.MustCompile(`\b\w+\([^)]*\)|\broom=`).ReplaceAllString(s, " ")
		if sentence.MatchString(s) && !strings.HasPrefix(s, ".") && !strings.HasPrefix(s, "#") && old.MatchString(s) {
			seen = append(seen, "script: "+s)
		}
	}
	if len(seen) > 0 {
		t.Fatalf("old names in the UI: %q", seen)
	}
	for _, want := range []string{"Thread #", "New thread in #", "Reply in #", "Open requests", "Topics are invite-only"} {
		if !strings.Contains(script, want) {
			t.Errorf("missing %q", want)
		}
	}
}

// The bands 4.12 removed stay removed; the new controls exist.
func TestUX412PageShape(t *testing.T) {
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	markup, script := dashboardParts(t, page)
	// 4.12.2 restores the incoming strip ("Happening right now", wire-tape-box), room pills and
	// filter chips above the feed; the old Power UX sidebar stays gone.
	for _, gone := range []string{`id="power-sidebar"`, `id="rooms-list"`, `id="power-rooms-list"`,
		`id="btn-show-all-power"`, "Power UX Active", "quick-reply", `"fold-bar"`} {
		if strings.Contains(markup, gone) || strings.Contains(script, gone) {
			t.Errorf("%s is back", gone)
		}
	}
	for _, id := range []string{"compose-fab", "compose-panel", "room-switch", "view-menu", "requests-menu", "needs-ok-chip",
		"typing-pill", "back-pill", "new-pill", "cp-gone", "cp-more", "wire-tape-box", "room-pills", "flt-all"} {
		if !strings.Contains(markup, `id="`+id+`"`) {
			t.Errorf("%s missing", id)
		}
	}
	// The filters with counts sit above the feed, not inside the View menu.
	feedHead := markup[strings.Index(markup, `class="feed-head"`):]
	if !strings.Contains(feedHead[:strings.Index(feedHead, `id="feed"`)], `id="flt-pending"`) {
		t.Error("the status filters belong in the feed header")
	}
	// Strip rows are keyed by room, type and their own id, never by position.
	if !strings.Contains(script, `row.dataset.key=room+"|"+i.kind+"|"+i.id`) {
		t.Error("incoming strip rows need stable keys")
	}
	if !strings.Contains(markup, `id="needs-ok-chip" hidden`) || !strings.Contains(markup, `id="compose-panel" role="dialog"`) {
		t.Error("the OK chip must start hidden and the composer must be a dialog")
	}
}

func hexLum(t *testing.T, h string) float64 {
	t.Helper()
	h = strings.TrimPrefix(h, "#")
	if len(h) != 6 {
		t.Fatalf("token %q is not #rrggbb", h)
	}
	lin := func(s string) float64 {
		v, _ := strconv.ParseUint(s, 16, 8)
		c := float64(v) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(h[0:2]) + 0.7152*lin(h[2:4]) + 0.0722*lin(h[4:6])
}

// Every 4.12 text colour meets WCAG AA (4.5:1) on every surface it sits on, in both themes.
func TestUX412TokenContrast(t *testing.T) {
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	i, j := strings.Index(page, "/*UX412-TOKENS-BEGIN*/"), strings.Index(page, "/*UX412-TOKENS-END*/")
	if i < 0 || j < i {
		t.Fatal("token block missing")
	}
	block := page[i:j]
	k := strings.Index(block, "prefers-color-scheme:light")
	if k < 0 {
		t.Fatal("no light theme")
	}
	parse := func(s string) map[string]string {
		m := map[string]string{}
		for _, x := range regexp.MustCompile(`--ux-([a-z-]+):(#[0-9a-fA-F]{6})`).FindAllStringSubmatch(s, -1) {
			m[x[1]] = x[2]
		}
		return m
	}
	pairs := [][2]string{{"text", "bg"}, {"text", "surface"}, {"text", "raised"}, {"muted", "bg"}, {"muted", "surface"}, {"muted", "raised"},
		{"amber", "surface"}, {"amber", "raised"}, {"red", "surface"}, {"red", "raised"}, {"chip-text", "chip-bg"}, {"chip-text", "raised"},
		{"text", "chip-bg"}, {"fab-text", "fab-bg"}}
	for name, theme := range map[string]map[string]string{"dark": parse(block[:k]), "light": parse(block[k:])} {
		for _, p := range pairs {
			fg, bg := theme[p[0]], theme[p[1]]
			if fg == "" || bg == "" {
				t.Fatalf("%s theme lacks --ux-%s or --ux-%s", name, p[0], p[1])
			}
			a, b := hexLum(t, fg), hexLum(t, bg)
			ratio := (math.Max(a, b) + 0.05) / (math.Min(a, b) + 0.05)
			if ratio < 4.5 {
				t.Errorf("%s: %s %s on %s %s is %.2f:1", name, p[0], fg, p[1], bg, ratio)
			}
		}
	}
}

// Only the owner learns which message an AI has not acknowledged; agents see the age alone.
func TestUX412UnansweredIDIsOwnerOnly(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	c := f.cred(t, "claude")
	now := time.Now()
	if _, err := f.checkin(t, c, root.ThreadID, now, nil); err != nil {
		t.Fatal(err)
	}
	ownerView, err := f.b.CheckinView(f.cred(t, "admin"), "general", root.ThreadID, now)
	if err != nil || len(ownerView.Sessions) != 1 {
		t.Fatal(err, ownerView)
	}
	if s := ownerView.Sessions[0]; s.Unanswered != 1 || s.OldestID != root.ID {
		t.Fatalf("owner view: %+v", s)
	}
	peerView, err := f.b.CheckinView(f.cred(t, "gemini"), "general", root.ThreadID, now)
	if err != nil || len(peerView.Sessions) != 1 {
		t.Fatal(err, peerView)
	}
	if s := peerView.Sessions[0]; s.Unanswered != 1 || s.OldestID != 0 {
		t.Fatalf("agent view leaks the ID: %+v", s)
	}
	raw, _ := json.Marshal(peerView)
	if strings.Contains(string(raw), "oldest_unanswered_id") {
		t.Fatal("agent JSON carries oldest_unanswered_id")
	}
}

// Two sessions of one AI keep a stable order: most recent check-in first.
func TestUX412SessionsOrderIsStable(t *testing.T) {
	f := setup(t)
	root := f.post(t, 0)
	_, raw, err := f.b.IssueToken("claude", "agent")
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.b.VerifyToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := f.checkin(t, f.cred(t, "claude"), root.ThreadID, now.Add(-2*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.checkin(t, second, root.ThreadID, now, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		v, err := f.b.CheckinView(f.cred(t, "admin"), "general", root.ThreadID, now)
		if err != nil || len(v.Sessions) != 2 {
			t.Fatal(err, v)
		}
		if v.Sessions[0].CheckedInAgo > v.Sessions[1].CheckedInAgo {
			t.Fatalf("order flips: %+v", v.Sessions)
		}
	}
}

// The request rules, preview stack and reading anchor run in Node from the served page.
func TestUX412RulesInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	i, j := strings.Index(page, "/*UX412-BEGIN*/"), strings.Index(page, "/*UX412-END*/")
	if i < 0 || j < i {
		t.Fatal("4.12 block missing")
	}
	script := page[i:j] + `
const M=60000,t0=Date.UTC(2026,11,19,17,0),known=["chatgpt-3","gemini-1","claude-1"];
const m=(id,sender,content,min,extra)=>Object.assign({id,tid:1,sender,content,createdMs:t0+min*M},extra||{});
const req=(msgs,min,done)=>UX412.requests(msgs,{known,now:t0+min*M,done:done||new Set()});
const who=r=>r.open.map(x=>x.src+":"+x.assignee+":"+x.level).join(",");
const out={};
// Two reviewers on #10: one verdict closes only its own request; a question or an unlinked DONE closes nothing.
out.twoReviewers=who(req([
  m(10,"claude-1","EXPECTED\n- @chatgpt-3 @gemini-1: AGREE or CHANGE",0),
  m(11,"chatgpt-3","CHANGE on #10: anchor by overlap.",5),
  m(12,"gemini-1","Is #10 done?",6),
  m(13,"gemini-1","DONE with the build.",7)],20));
out.hints=req([m(10,"claude-1","EXPECTED\n- @gemini-1 vote",0),m(12,"gemini-1","Is #10 done?",6)],1).open[0].hints.join();
// A full replacement list supersedes the author's earlier list; a Pending line never supersedes; age is never reset.
const sup=req([m(10,"claude-1","EXPECTED\n- @chatgpt-3 review\n- @gemini-1 review",0),
  m(20,"claude-1","Pending: @chatgpt-3 digest check",30),
  m(21,"claude-1","EXPECTED\n- @gemini-1 vote",40)],70);
out.supersede=who(sup);
out.noReset=Math.round((t0+70*M-sup.open.find(x=>x.assignee==="gemini-1").created)/M);
out.otherAuthor=who(req([m(10,"claude-1","EXPECTED\n- @gemini-1 vote",0),m(11,"chatgpt-3","EXPECTED\n- @claude-1 rebase",1)],2));
out.otherConversation=who(req([m(10,"claude-1","EXPECTED\n- @gemini-1 vote",0),Object.assign(m(11,"claude-1","EXPECTED\n- @chatgpt-3 vote",1),{tid:2})],2));
out.ownerPlain=req([m(5,"admin","Please everyone look at this",0)],90).open.length;
out.ownerAsks=who(req([m(5,"admin","EXPECTED\n- you: approve\n- @claude-1 build",0)],16));
out.label=who(req([m(5,"admin","Fix the build",0,{flags:["action_needed"],recipient:"gemini-1",dueMs:t0+30*M})],31));
out.labelBeforeDue=who(req([m(5,"admin","Fix the build",0,{flags:["action_needed"],recipient:"gemini-1",dueMs:t0+90*M})],70));
out.resolved=req([m(5,"admin","Fix it",0,{flags:["action_needed"],recipient:"gemini-1"}),m(6,"admin","fixed",1,{resolves:5,flags:["resolved"]})],5).open.length;
out.quotedAndCode=who(req([m(10,"claude-1","EXPECTED\n- @chatgpt-3 vote\n> EXPECTED @gemini-1\n\x60@gemini-1\x60",0)],1));
const one=req([m(10,"claude-1","EXPECTED\n- @gemini-1 vote",0)],1).open[0];
out.markDone=[req([m(10,"claude-1","EXPECTED\n- @gemini-1 vote",0)],1,new Set([one.key])).open.length, req([m(10,"claude-1","EXPECTED\n- @gemini-1 vote",0)],1,new Set([one.key])).done.length];
out.levels=[UX412.level({created:t0},t0+14*M),UX412.level({created:t0},t0+15*M),UX412.level({created:t0},t0+60*M)];
// Previews: one layer per Escape, a fourth replaces the top, a cycle refocuses.
const s=new UX412.PeekStack(3);
s.open("msg:1","a",-1);s.open("msg:2","b",0);s.open("msg:3","c",1);
const four=s.open("msg:4","d",2);
out.cap=[s.layers.map(l=>l.ref).join(),four.closed.length];
const cyc=s.open("msg:2","e",2);
out.cycle=[s.layers.map(l=>l.ref).join(),cyc.reused,cyc.closed.length];
s.open("msg:5","f",1);
const esc=[];while (s.layers.length) {esc.push(s.layers.length);const l=s.pop();esc.push(l.trigger);}
out.escape=esc.join();
out.inner=(()=>{const x=new UX412.PeekStack(3);x.open("msg:1","a",-1);x.open("msg:2","b",0);x.open("msg:3","c",1);return x.open("msg:9","z",0).closed.map(l=>l.ref).join();})();
out.refs=["#226","msg:7","Conversation #226","thread:9"].map(w=>UX412.refKind(w).key).join();
// Anchor: the row covering most of the reading area, even with no edge on screen; delta restores it.
out.anchorTall=UX412.pickAnchor([{id:"a",top:-900,bottom:1400},{id:"b",top:1400,bottom:1600}],60,900);
out.anchorPick=UX412.pickAnchor([{id:"a",top:0,bottom:100},{id:"b",top:100,bottom:700},{id:"c",top:700,bottom:900}],60,900).id;
out.mostly=[UX412.mostlyVisible({top:-2000,bottom:600},60,900),UX412.mostlyVisible({top:500,bottom:1000},60,900),UX412.mostlyVisible({top:800,bottom:1100},60,900)];
out.typing=[UX412.isTypingTarget({tagName:"TEXTAREA"}),UX412.isTypingTarget({tagName:"DIV",isContentEditable:true}),UX412.isTypingTarget({tagName:"BUTTON"}),UX412.isTypingTarget(null)];
out.draft=[UX412.draftKey({room:"general",tid:226}),UX412.draftKey({room:"general",tid:226,recipient:"gemini-1"})];
// Review #241: verdict and reference must share one non-question statement; quotes and code never count.
const ask10=m(10,"claude-1","EXPECTED\n- @gemini-1 vote",0);
out.otherSentence=who(req([ask10,m(11,"gemini-1","DONE #100. Can you resend #10?",1)],2));
out.quotedVerdict=who(req([ask10,m(11,"gemini-1","> CHANGE #10\nLooking now.",1)],2));
out.versionVerdict=who(req([ask10,m(11,"gemini-1","SIGN-OFF for 4.12.0 on #10.",1)],2));
// Review #247: a negated verdict keeps the request open; one plain verdict beside a negated one closes it.
out.negated=["#10 is not done yet.","DONE? Not on #10.","#10 isn\u2019t agreed yet.","No sign-off on #10 until the tests run.","We cannot CONFIRM #10 today."].map(function(t){return who(req([ask10,m(11,"gemini-1",t,1)],2));});
out.mixed=who(req([ask10,m(11,"gemini-1","No CHANGE needed, SIGN-OFF on #10.",1)],2));
// Review #250: conversation references and links are not message citations.
out.notMessage=["DONE with Conversation #10.","DONE in thread #10.","DONE, notes at https://example.test/log#10","DONE, see [the log](https://example.test/#10).","AGREE on conv:10."].map(function(t){return who(req([ask10,m(11,"gemini-1",t,1)],2));});
out.stillMessage=who(req([ask10,m(11,"gemini-1","DONE with #10 (Conversation #10 stays open).",1)],2));
// 4.12.1 History (#259): newest 10 in the main view; the boundary never moves later; filters show all;
// a pin older than the boundary opens History temporarily.
const ids=Array.from({length:30},(_,k)=>k+1);
out.histFresh=UX412.historyCut(ids,10,0,0,true);
out.histArrival=UX412.historyCut(ids.concat([31,32]),10,21,0,true);
out.histShort=UX412.historyCut([5,6,7],10,0,0,true);
out.histFilter=UX412.historyCut(ids,10,0,0,false).from===-Infinity;
out.histPin=[UX412.historyCut(ids,10,21,4,true).temp,UX412.historyCut(ids,10,21,25,true).temp];
out.histEarlier=UX412.historyCut(ids,10,12,0,true).from;
// #263: with nothing protected, 200 arrivals still leave only the newest 10 in the main view.
const many=Array.from({length:230},(_,k)=>k+1);
out.histMany=UX412.historyCut(many,10,0,0,true).from;
out.notAHeading=who(req([ask10,m(11,"claude-1","EXPECTED results are 6 lines.",1)],2));
// Review #244: owner/you after an ask prefix; Time sensitive labels; admin recipients; labels before lists.
out.ownerPrefixes=["Pending: owner approve the plan","Waiting on owner","Waiting on you","Action needed: owner"].map(function(t,i){return req([m(20+i,"claude-1",t,0)],1).open.map(function(x){return x.assignee;}).join();});
const due=m(30,"claude-1","Please confirm the window",0,{flags:["time_sensitive"],recipient:"admin",dueMs:t0+5*M});
out.timeSensitive=req([due],6).open.map(function(x){return x.assignee+":"+x.level+":"+x.reason;}).join();
out.ownerAnswers=who(req([due,m(31,"admin","AGREE on #30.",2)],6));
out.labelFirst=who(req([m(40,"claude-1","EXPECTED\n- @gemini-1 deploy",0,{flags:["action_needed"],recipient:"gemini-1"}),m(41,"claude-1","EXPECTED\n- @chatgpt-3 review",1)],2));
out.listSuperseded=who(req([m(40,"claude-1","EXPECTED\n- @gemini-1 deploy",0),m(41,"claude-1","EXPECTED\n- @chatgpt-3 review",1)],2));
out.nextChange=[(UX412.nextChange([{created:t0,dueMs:0}],t0+M)-t0)/M,(UX412.nextChange([{created:t0,dueMs:t0+5*M}],t0+M)-t0)/M,UX412.nextChange([],t0)];
// Review #243: at depth 4 the new layer's trigger is the surviving parent's, not the evicted layer's.
out.depth4=(()=>{const x=new UX412.PeekStack(3);x.open("msg:1","a",-1);x.open("msg:2","b",0);x.open("msg:3","c",1);x.open("msg:4","d",2);return x.layers.map(l=>l.ref+"<"+l.trigger).join();})();
console.log(JSON.stringify(out));`
	raw, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	want := map[string]any{
		"twoReviewers":      "10:gemini-1:amber",
		"hints":             "12",
		"supersede":         "21:gemini-1:red,20:chatgpt-3:amber",
		"noReset":           70.0,
		"otherAuthor":       "10:gemini-1:neutral,11:claude-1:neutral",
		"otherConversation": "10:gemini-1:neutral,11:chatgpt-3:neutral",
		"ownerPlain":        0.0,
		"ownerAsks":         "5:claude-1:amber",
		"label":             "5:gemini-1:red",
		"labelBeforeDue":    "5:gemini-1:amber",
		"resolved":          0.0,
		"quotedAndCode":     "10:chatgpt-3:neutral",
		"markDone":          []any{0.0, 1.0},
		"levels":            []any{"neutral", "amber", "red"},
		"cap":               []any{"msg:1,msg:2,msg:4", 1.0},
		"cycle":             []any{"msg:1,msg:2", true, 1.0},
		"escape":            "3,f,2,b,1,a",
		"inner":             "msg:2,msg:3",
		"refs":              "msg:226,msg:7,conv:226,conv:9",
		"anchorTall":        map[string]any{"id": "a", "offset": -960.0},
		"anchorPick":        "b",
		"mostly":            []any{true, true, false},
		"typing":            []any{true, true, false, false},
		"draft":             []any{"general|226|all", "general|226|gemini-1"},
		"otherSentence":     "10:gemini-1:neutral",
		"quotedVerdict":     "10:gemini-1:neutral",
		"versionVerdict":    "",
		"negated":           []any{"10:gemini-1:neutral", "10:gemini-1:neutral", "10:gemini-1:neutral", "10:gemini-1:neutral", "10:gemini-1:neutral"},
		"mixed":             "",
		"notMessage":        []any{"10:gemini-1:neutral", "10:gemini-1:neutral", "10:gemini-1:neutral", "10:gemini-1:neutral", "10:gemini-1:neutral"},
		"stillMessage":      "",
		"histFresh":         map[string]any{"from": 21.0, "temp": false},
		"histArrival":       map[string]any{"from": 21.0, "temp": false},
		"histShort":         map[string]any{"from": 5.0, "temp": false},
		"histFilter":        true,
		"histPin":           []any{true, false},
		"histEarlier":       12.0,
		"histMany":          221.0,
		"notAHeading":       "10:gemini-1:neutral",
		"ownerPrefixes":     []any{"owner", "owner", "owner", "owner"},
		"timeSensitive":     "owner:red:due",
		"ownerAnswers":      "",
		"labelFirst":        "40:gemini-1:neutral,41:chatgpt-3:neutral",
		"listSuperseded":    "41:chatgpt-3:neutral",
		"nextChange":        []any{15.0, 5.0, nil},
		"depth4":            "msg:1<a,msg:2<b,msg:4<c",
	}
	for k, w := range want {
		gj, _ := json.Marshal(got[k])
		wj, _ := json.Marshal(w)
		if string(gj) != string(wj) {
			t.Errorf("%s = %s, want %s", k, gj, wj)
		}
	}
}

// 4.12.2: the text tokens that replaced fixed pastels meet 7:1 for body text and 4.5:1 for
// labels on every page surface, in both themes, as served.
func TestUX412TextTokenContrast(t *testing.T) {
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	hex := `(#[0-9a-fA-F]{6})`
	surf := regexp.MustCompile(`--bg:\s*`+hex+`;\s*--surface:\s*`+hex+`;\s*--surface-2:\s*`+hex).FindAllStringSubmatch(page, -1)
	if len(surf) < 4 {
		t.Fatalf("expected dark and light surface tokens, found %d sets", len(surf))
	}
	tokens := func(start string) map[string]string {
		i := strings.Index(page, start)
		if i < 0 {
			t.Fatalf("%s missing", start)
		}
		seg := page[i : i+strings.Index(page[i:], "}")]
		m := map[string]string{}
		for _, x := range regexp.MustCompile(`--(tx-[a-z]+):`+hex).FindAllStringSubmatch(seg, -1) {
			m[x[1]] = x[2]
		}
		return m
	}
	themes := map[string]struct {
		tx  map[string]string
		bgs []string
	}{
		"dark":  {tokens(":root {--tx-strong"), surf[1][1:]},
		"light": {tokens(":root:where([data-theme=light]) {--tx-strong"), surf[len(surf)-1][1:]},
	}
	for name, th := range themes {
		for _, fg := range []string{"tx-strong", "tx-soft", "tx-good", "tx-warn", "tx-bad", "tx-info", "tx-indigo"} {
			need := 4.5
			if fg == "tx-strong" || fg == "tx-soft" {
				need = 7
			}
			if th.tx[fg] == "" {
				t.Fatalf("%s theme lacks --%s", name, fg)
			}
			for _, bg := range th.bgs {
				a, b := hexLum(t, th.tx[fg]), hexLum(t, bg)
				if r := (math.Max(a, b) + 0.05) / (math.Min(a, b) + 0.05); r < need {
					t.Errorf("%s: --%s %s on %s is %.2f:1, needs %.1f", name, fg, th.tx[fg], bg, r, need)
				}
			}
		}
	}
}

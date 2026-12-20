package main

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// 4.14.1 (#369): request reminders and provenance, pill wording, and older-history counts, run on
// the exact served script.
func TestUX4141RulesInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	block := func(name string) string {
		i, j := strings.Index(page, "/*"+name+"-BEGIN*/"), strings.Index(page, "/*"+name+"-END*/")
		if i < 0 || j < i {
			t.Fatalf("%s block missing", name)
		}
		return page[i:j]
	}
	script := block("UX412") + block("PILL4141") + block("HIST4141") + `
const M=60000,t0=Date.UTC(2026,11,20,4,0),known=["chatgpt-3","gemini-1","claude-1"];
const m=(id,sender,content,min,extra)=>Object.assign({id,tid:1,sender,content,createdMs:t0+min*M},extra||{});
const req=(msgs,min,done)=>UX412.requests(msgs,{known,now:t0+min*M,done:done||new Set()});
const who=r=>r.open.map(x=>x.src+":"+x.assignee).sort().join(",");
const out={};
const root=m(10,"claude-1","EXPECTED\n- @chatgpt-3 review the pills",0);
// Citing an earlier number never merges: #11 is its own request, and a verdict on #10 leaves it open.
out.noMerge=who(req([root,m(11,"claude-1","Pending: @chatgpt-3 after #10 please check the mobile layout",1),m(12,"chatgpt-3","Confirmed #10.",5)],6));
out.negated=who(req([root,m(12,"chatgpt-3","Not confirmed #10 yet.",5)],6));
// The one reminder form refreshes the root: no new request, age kept, reminder noted.
const rem=m(13,"claude-1","Reminder: @chatgpt-3 still need your review of #10",30);
const r1=req([root,rem],40);
out.reminder=who(r1)+"|"+r1.open[0].reminders.join()+"|"+((r1.open[0].created-t0)/M);
out.reminderLine=r1.open[0].line;
// A verdict citing the reminder's number answers the root.
out.answerViaReminder=who(req([root,rem,m(14,"chatgpt-3","AGREE on #13.",41)],42));
// Root not loaded: the reminder is its own request; once the root loads, it links.
out.unloadedRoot=who(req([rem],40));
// No citation, two citations, two assignees, another conversation, code and quotes: all separate.
out.noCite=who(req([root,m(13,"claude-1","Reminder: @chatgpt-3 please review",30)],40));
out.twoCites=who(req([root,m(13,"claude-1","Reminder: @chatgpt-3 see #10 and #9",30)],40));
out.twoNames=who(req([root,m(13,"claude-1","Reminder: @chatgpt-3 @gemini-1 see #10",30)],40));
out.otherConv=who(req([root,m(13,"claude-1","Reminder: @chatgpt-3 see #10",30,{tid:2})],40));
out.codeCite=who(req([root,m(13,"claude-1","Reminder: @chatgpt-3 see ` + "`#10`" + `",30)],40));
out.quoted=who(req([root,m(13,"claude-1","> Reminder: @chatgpt-3 see #10",30)],40));
// A labeled message stays its own request even in reminder form.
out.flagged=who(req([root,m(13,"claude-1","Reminder: @chatgpt-3 see #10",30,{flags:["action_needed"]})],40));
// A Done key survives recomputes and a later reminder.
const key=req([root],1).open[0].key;
const d=req([root,rem],40,new Set([key]));
out.doneKept=d.open.length+":"+d.done.length;
// Provenance: a restated list carries the earliest start and says where it came from.
const re=req([root,m(20,"claude-1","EXPECTED\n- @chatgpt-3 review the pills and the counts",50)],60);
out.carried=re.open[0].src+":"+re.open[0].carriedFrom+":"+((re.open[0].created-t0)/M);
// Pills.
out.here=[30,600,4*3600,Infinity].map(PILL4141.hereText).join("|");
out.initials=["claude-1","gemini-1","chatgpt-3","zed"].map(PILL4141.initial).join("");
// Older history.
out.roomCount=HIST4141.countText({thread:false,loaded:150,total:363,held:2});
out.convCount=HIST4141.countText({thread:true,loaded:40,hasOlder:true})+"|"+HIST4141.countText({thread:true,loaded:40,hasOlder:false});
out.liveOver=HIST4141.countText({thread:false,loaded:12,total:10,held:0});
const add=HIST4141.added(new Set([5,6]),[{id:5,thread_id:1},{id:6,thread_id:1},{id:3,thread_id:1},{id:2,thread_id:226},{id:1,thread_id:226},{id:4,thread_id:0}]);
out.added=add.total+":"+add.parts.map(p=>p.tid+"="+p.n).join(",");
out.progress=HIST4141.progress(3);
// 4.14.2 (#410): a post that arrives during the run is newer than where it started, so it is not older.
const live=HIST4141.added(new Set([5,6]),[{id:5,thread_id:1},{id:6,thread_id:1},{id:7,thread_id:1},{id:3,thread_id:1},{id:2,thread_id:226},{id:1,thread_id:226},{id:4,thread_id:0}],5);
out.addedLive=live.total+":"+live.parts.map(p=>p.tid+"="+p.n).join(",");
// 4.14.2 (#407): a reminder that adds a new ask stays its own request; only "@handle #N" links.
out.reminderNewAsk=who(req([root,m(11,"claude-1","Reminder: @chatgpt-3 after #10 please check the mobile layout",1),m(12,"chatgpt-3","Confirmed #10.",5)],6));
out.reminderBare=who(req([root,m(13,"claude-1","Reminder: @chatgpt-3 #10",30)],40));
console.log(JSON.stringify(out));`
	raw, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	want := map[string]string{
		"noMerge":           "11:chatgpt-3",
		"negated":           "10:chatgpt-3",
		"reminder":          "10:chatgpt-3|13|0",
		"reminderLine":      "- @chatgpt-3 review the pills",
		"answerViaReminder": "",
		"unloadedRoot":      "13:chatgpt-3",
		"noCite":            "10:chatgpt-3,13:chatgpt-3",
		"twoCites":          "10:chatgpt-3,13:chatgpt-3",
		"twoNames":          "10:chatgpt-3,13:chatgpt-3,13:gemini-1",
		"otherConv":         "10:chatgpt-3,13:chatgpt-3",
		"codeCite":          "10:chatgpt-3,13:chatgpt-3",
		"quoted":            "10:chatgpt-3",
		"flagged":           "10:chatgpt-3,13:chatgpt-3",
		"doneKept":          "0:1",
		"carried":           "20:10:0",
		"here":              "active here just now|active here 10m ago|quiet here 4h|not seen here yet",
		"initials":          "CGOZ",
		"roomCount":         "Loaded 150 of 363 released and stopped · 2 held (all shown)",
		"convCount":         "40 loaded here · older messages may exist|40 loaded here",
		"liveOver":          "Loaded 12 of 12 released and stopped",
		"added":             "4:226=2,1=1,4=1",
		"progress":          "Loading page 3 of up to 10…",
		"addedLive":         "4:226=2,1=1,4=1",
		"reminderNewAsk":    "11:chatgpt-3",
		"reminderBare":      "10:chatgpt-3",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// The pill is neutral at every level and its colour lives only on worded reason tags; the old
// status-like dot is gone. Pills carry an inline Done that is a sibling of the opener, not inside it.
func TestUX4141PageShape(t *testing.T) {
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	for _, gone := range []string{
		`.checkin-bar .checkin-chip::before`,
		`.checkin-chip.ci-amber {color:var(--ux-amber)`,
		`.checkin-chip.ci-red {color:var(--ux-red)`,
	} {
		if strings.Contains(page, gone) {
			t.Errorf("still present: %s", gone)
		}
	}
	for _, want := range []string{
		`.checkin-chip.ci-amber,.checkin-chip.ci-red {color:var(--ux-muted);border-color:var(--ux-line);}`,
		`text:"Late: `, `text:"Waiting: `, `className="ci-badge"`,
		`wrap.append(badge,done);`, `done.className="req-inline-done"`, `"Load up to 500 older"`, `"Load 50 older"`,
		`setAttribute("role","status")`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing: %s", want)
		}
	}
}

// 4.14.2 (#410): Open in the older-history summary shows the thread in place, unfolded with its
// history open, instead of switching to the thread's own view (which reloads only its newest page).
func TestUX4142OpenOlderInPlace(t *testing.T) {
	page := buildDashboardHTML("https://example.org", "", "")
	for _, want := range []string{
		`open.onclick=function(){openOlderHere(p.tid);};`,
		`historyOpen.add(API_PREFIX+"|"+currentRoom+"|"+tid)`,
		`collapsedThreads.delete(tid);saveFolds();`,
		`focusThreadBox(tid);`,
		`[data-act="collapse"]:not(:disabled)`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}
	if strings.Contains(page, `open.onclick=function(){selectThread(p.tid,"");};`) {
		t.Error("Open still switches to the thread view")
	}
}

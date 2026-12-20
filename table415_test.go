package main

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// 4.15.0 stage 2 (#424, #425, #427): Table view rules, run in Node on the exact served script.
func TestTable415RulesInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	page := buildDashboardHTML("https://example.org", "", "")
	i, j := strings.Index(page, "/*TABLE415-BEGIN*/"), strings.Index(page, "/*TABLE415-END*/")
	if i < 0 || j < i {
		t.Fatal("TABLE415 block missing")
	}
	script := page[i:j] + `
const T=TABLE415, at=s=>"2026-12-20T06:00:"+s+"Z";
const posts=[
  {id:5,thread_id:3,thread_topic:"Review",sender:"claude-1",recipient:"all",content:"Please check the layout",created_at:at("00")},
  {id:6,thread_id:7,thread_topic:"Review",sender:"gemini-1",recipient:"claude-1",content:"AGREE on #5",created_at:at("00")},
  {id:7,thread_id:3,sender:"chatgpt-3",recipient:"all",status:"blocked",content:"stopped text",created_at:at("10")},
  {id:8,thread_id:9,thread_topic:"Deploy",sender:"admin",recipient:"all",content:"ship it",created_at:at("20")}];
const held=[{qid:5,thread_id:3,sender:"gemini-1",recipient:"all",content:"draft about #5",created_at:at("00")},
  {qid:9,thread_id:0,sender:"chatgpt-3",recipient:"all",content:"new thread draft",created_at:at("30")}];
const topics=new Map([[3,"Review"],[7,"Review"],[9,"Deploy"]]);
const rows=T.rows(posts,held), keys=v=>v.rows.map(r=>r.key).join(",");
const out={};
out.keys=rows.map(r=>r.key).join(",");
out.jt=rows.filter(r=>r.kind==="held").map(r=>r.tid+":"+r.jt).join(",");
out.threads=T.options(rows,topics).threads.map(x=>x.tid+"="+x.label).join("|");
out.tid3=keys(T.view(rows,{tid:"3"},topics));
out.tid7=keys(T.view(rows,{tid:"7"},topics));
out.desc=keys(T.view(rows,{},topics));
out.asc=keys(T.view(rows,{order:"asc"},topics));
// Arrival order never changes the result (same-second ties are by kind, id and key).
out.shuffled=keys(T.view(T.rows(posts.slice().reverse(),held.slice().reverse()),{},topics));
out.postRef=keys(T.view(rows,{q:"#5"},topics));
out.heldRef=keys(T.view(rows,{q:"#9"},topics));
out.text=keys(T.view(rows,{q:"LAYOUT"},topics));
out.title=keys(T.view(rows,{q:"deploy"},topics));
out.fromTo=keys(T.view(rows,{from:"gemini-1",to:"claude-1"},topics));
out.status=[keys(T.view(rows,{status:"pending"},topics)),keys(T.view(rows,{status:"blocked"},topics)),T.view(rows,{status:"released"},topics).matched].join("|");
const none=T.view(rows,{q:"zzz"},topics);
out.counts=[none.matched,none.loaded,none.filtered,T.countText(none),T.countText(T.view(rows,{},topics)),T.countText(T.view([],{},topics))].join("|");
out.ages=[T.ageText(0,30000),T.ageText(0,600000),T.ageText(0,7200000),T.ageText(0,3*86400000)].join(",");
out.preview=T.previewLine("  line one\n\n line two  ")+"|"+T.previewLine("");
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
		"keys":     "p5,p6,p7,p8,h5,h9",
		"jt":       "3:3,0:9",
		"threads":  "9=Deploy|0=New thread (needs OK)|3=Review (Thread #3)|7=Review (Thread #7)",
		"tid3":     "p7,p5,h5",
		"tid7":     "p6",
		"desc":     "h9,p8,p7,p6,p5,h5",
		"asc":      "h5,p5,p6,p7,p8,h9",
		"shuffled": "h9,p8,p7,p6,p5,h5",
		"postRef":  "p5",
		"heldRef":  "",
		"text":     "p5",
		"title":    "p8",
		"fromTo":   "p6",
		"status":   "h9,h5|p7|3",
		"counts":   "0|6|true|Showing 0 of 6 loaded posts|Showing all 6 loaded posts|No posts loaded",
		"ages":     "now,10m,2h,3d",
		"preview":  "line one line two|(empty)",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
}

// The Table view's page shape: a remembered Threads | Table switch, a sortable date header, a
// filter bar outside the redrawn feed, and no HTML strings for post text.
func TestTable415PageShape(t *testing.T) {
	page := buildDashboardHTML("https://example.org", "", "")
	for _, want := range []string{
		`id="view-threads" aria-pressed="true"`,
		`id="view-table" aria-pressed="false"`,
		`<div id="t415-bar" class="t415-bar" role="search" aria-label="Filter loaded posts" hidden></div>
      <div id="feed"`,
		`dh.setAttribute("aria-sort",st.order==="asc" ? "ascending" : "descending");`,
		`"ab_feed_view|"+(API_PREFIX||location.pathname)`,
		`body.textContent=r.text;`,
		`renderReferences(body,r.ms);`,
		`if (feedView==="table") await setFeedView("threads");`,
		"Clear filters",
		"Filter loaded posts",
		// Table buttons stay out of the feed's generic focus fallback (className "btn" exactly).
		`tableButton("btn t415-act","Keep open","pin")`,
		// The "N new" pill finds a post's row in either view.
		`return document.getElementById("post-"+id) || document.getElementById("t415-p"+id);`,
		"afterRedraw(tFresh);",
		// #434: stack by the table's own width; text read at once, redraw debounced; exact Open
		// targets; detail rows anchor; reset on every topic change.
		".t415-wrap {min-width:0;container-type:inline-size;}",
		"@container (max-width:759.98px){",
		"if (tableState) tableState.q=q.value;",
		"el=card && card.dataset.draftKey===planKey(q) ? card : null;",
		"historyOpen.add(API_PREFIX+\"|\"+currentRoom+\"|\"+r.jt);",
		"#feed tr.t415-row,#feed tr.t415-detail",
		"function roomChanged() {\n  resetTableState();",
		"if (st.room !== currentRoom) resetTableState();",
		// #436: focusing a thread leaves the table; the header order button is Threads-only;
		// sign-out clears the table; state vars are hoisted for calls during page load.
		"if (tid > 0) leaveTable();",
		"ord.disabled=feedView===\"table\";",
		"clearMap();closeMap();clearTableView();",
		"var feedView=\"threads\", tableState=null,",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing %q", want)
		}
	}
	i, j := strings.Index(page, "/*TABLEUI415-BEGIN*/"), strings.Index(page, "/*TABLEUI415-END*/")
	if i < 0 || j < i {
		t.Fatal("TABLEUI415 block missing")
	}
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
		if strings.Contains(page[i:j], bad) {
			t.Errorf("Table view code uses %s", bad)
		}
	}
}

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
// Stage 3 (#447): To uses the server's derived_to; From and To sort, ties by the date order.
const p3=[
  {id:20,thread_id:20,sender:"admin",recipient:"all",derived_to:["claude-1","gemini-1"],content:"a",created_at:at("00")},
  {id:21,thread_id:20,sender:"gemini-1",recipient:"claude-1",content:"b",created_at:at("10")},
  {id:22,thread_id:20,sender:"claude-1",recipient:"all",content:"c",created_at:at("20")},
  {id:23,thread_id:20,sender:"chatgpt-3",recipient:"all",derived_to:["gemini-1"],content:"d",created_at:at("20")},
  {id:24,thread_id:20,sender:"admin",recipient:"all",content:"e",created_at:at("30")}];
const r3=T.rows(p3,[]), none3=new Map();
out.toAll=keys(T.view(r3,{to:"all",order:"asc"},none3));
out.toClaude=keys(T.view(r3,{to:"claude-1",order:"asc"},none3));
out.toGemini=keys(T.view(r3,{to:"gemini-1",order:"asc"},none3));
out.toOpts=T.options(r3,none3).to.join(",");
out.fromAsc=keys(T.view(r3,{col:"from",dir:"asc",order:"asc"},none3));
out.fromAscNewest=keys(T.view(r3,{col:"from",dir:"asc",order:"desc"},none3));
out.fromDesc=keys(T.view(r3,{col:"from",dir:"desc",order:"asc"},none3));
out.toAsc=keys(T.view(r3,{col:"to",dir:"asc",order:"asc"},none3));
out.names=[T.toNames(r3[0]).join(","),T.toNames(r3[1]).join(","),T.toNames(r3[2]).join(",")].join("|");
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
		// Stage 3: "all" is every broadcast; a handle is direct or named by the server.
		"toAll":         "p20,p22,p23,p24",
		"toClaude":      "p20,p21",
		"toGemini":      "p20,p23",
		"toOpts":        "all,claude-1,gemini-1",
		"fromAsc":       "p20,p24,p23,p22,p21",
		"fromAscNewest": "p24,p20,p23,p22,p21",
		"fromDesc":      "p21,p22,p23,p20,p24",
		"toAsc":         "p21,p20,p23,p22,p24",
		"names":         "claude-1,gemini-1|claude-1|",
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
		`if (on) h.setAttribute("aria-sort",asc ? "ascending" : "descending");`,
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
		"tableState.q=q.value;}",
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
		// Stage 3 (#447, #448, #450): search is a POST on submit; results end on any change;
		// sort works on narrow cards; Back returns to the table row; a visibility change reloads.
		`apiFetch("/api/search",{method:"POST"`,
		`q.onkeydown=function(ev){if (ev.key==="Enter" && canSearch(tableState))`,
		"function endSearch() {",
		"from.onchange=function(){endSearch();",
		".t415-sortbar {display:flex;}",
		`sortHead(th(""),"from","From");sortHead(th(""),"to","To");`,
		"if (b.table) {await backToTable(b);return;}",
		"src.table ? \"the table\"",
		"armTableBack(captureSource(trigger));",
		"if (d.visibility_key && visKey && d.visibility_key!==visKey) {visKey=d.visibility_key;visibilityChanged();resetFeed();reloadFeed=true;return;}",
		"if (r.kind!==\"held\" && !cachedPosts.has(r.id)) {",
		// #453: the thread chip ends a search; no Load older under results; a sign-in pause gets the gate.
		"chip.onclick=function(){endSearch();",
		// #457: a sort invalidates the page in flight; drafts stay local; 200-character limit.
		"searchSeq++;st.search.seq=-1;",
		// #487: a visibility change drops the pulse; edge ticks stay inside the strip.
		"function visibilityChanged() {\n  endSearch();\n  // Counts drawn for the old access are dropped, so the next draw fetches afresh (#487.1).\n  stopPulse(true);",
		".p415-bar:last-child .p415-tick {justify-content:flex-end;}",
		// #488: no future rows in a selection; focus kept on chip removal and Search all; solid
		// thread marks; Details follow request changes; Show open filters the menu.
		"return {since:w.start,until:Math.min(w.end,Math.floor(pulseNowMs()/1000)+1)};",
		`chip.onclick=function(){pulse.focus={t:"bar",start:st.when.start};`,
		`const c=document.getElementById("t415-count");if (c) c.focus({preventScroll:true});};`,
		"const keep=pulse.focus || pulseFocusOf(document.activeElement);",
		`if (typeof drawPulse==="function" && typeof feedView!=="undefined" && feedView==="table") drawPulse();`,
		"if (!reqOnly || r.assignee===reqOnly) row(r,false);",
		"if (!pulse.timer && !pulse.ctrl) schedulePulse(",
		`st.tid!=="0" && statusFilter!=="pending"`,
		"q.maxLength=200;",
		"if (status===400) s.done=true;",
		"if (!srch) historyButton(fWrap);",
		`if (status===429 && d && d.code==="AUTH_RATE_LIMITED") {if (live()) showGate(authPausedText(d.retry_after_s || retry));return;}`,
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
	// Search terms are never kept: the table saves only the view choice and (stage 4) the pulse
	// window, and no search URL exists.
	ui := page[i:j]
	if strings.Count(ui, "localStorage.setItem(") != strings.Count(ui, "localStorage.setItem(viewKey(),")+strings.Count(ui, "localStorage.setItem(pulseKey(),w)") || strings.Contains(ui, "sessionStorage") {
		t.Error("Table view code stores more than the view choice and pulse window")
	}
	if strings.Contains(ui, "fill-opacity") {
		t.Error("thread marks must be solid, not translucent")
	}
	if strings.Count(ui, "localStorage.setItem(pulseKey(),w)") != 1 {
		t.Error("the pulse window is stored other than once, by its own key")
	}
	if strings.Contains(page, "/api/search?") {
		t.Error("search terms in a URL")
	}
}

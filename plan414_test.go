package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf16"
)

// The pre-4.14.0 in-place replacement, kept as the oracle for the shared plan.
func scrubLegacy(text string, pol PrivacyPolicy, prefix string) string {
	out := text
	words := append([]string(nil), pol.Watchwords...)
	sort.SliceStable(words, func(i, j int) bool { return len(words[i]) > len(words[j]) })
	for _, w := range words {
		wt := strings.TrimSpace(w)
		if wt == "" {
			continue
		}
		if reW, err := regexp.Compile(`(?i)` + regexp.QuoteMeta(wt)); err == nil {
			out = reW.ReplaceAllString(out, "["+prefix+":COMPARTMENT]")
		}
	}
	for _, r := range []struct {
		re  *regexp.Regexp
		tok string
	}{{reEmail, "EMAIL"}, {reSSN, "SSN"}, {rePhone, "PHONE"}, {reKeys, "SECRET"}, {rePEM, "PRIVATE_KEY"}, {reDSN, "DB_URI"}, {reEnv, "ENV_SECRET"}, {reDrive, "DRIVE_URL"}, {reGCS, "BUCKET"}} {
		out = r.re.ReplaceAllString(out, "["+prefix+":"+r.tok+"]")
	}
	return out
}

func u16(s string) int { return len(utf16.Encode([]rune(s))) }

// TestPlan414MatchesLegacyScrub: on realistic mixed text the shared plan hides exactly what the
// old replacement hid. Watchwords are chosen so they cannot match inside a replacement token.
func TestPlan414MatchesLegacyScrub(t *testing.T) {
	pol := PrivacyPolicy{Watchwords: []string{"Project Falcon", "falcon", "zebra-9"}}
	parts := []string{"hello ", "mail a.b@example.org ", "call 415-555-0100 ", "ssn 123-45-6789 ", "key sk-abcdefghijklmnop ",
		"PASSWORD=hunter2 ", "postgres" + ":/" + "/u:p@h/db ", "https://docs.google.com/d/abc ", "gs://example-bucket/x ", "Project Falcon ",
		"FALCON ", "zebra-9 ", "😀 ", "naïve ", "\n", "API_KEY=sk-abcdefghijklmnop ", "drive.google.com/file?u=a@example.com ",
		"-----BEGIN RSA " + "PRIVATE KEY----- ", "x@example.net,", "(415) 555-0100 "}
	rng := rand.New(rand.NewPCG(4, 14))
	for n := 0; n < 3000; n++ {
		var sb strings.Builder
		for k := rng.IntN(8) + 1; k > 0; k-- {
			sb.WriteString(parts[rng.IntN(len(parts))])
		}
		text := sb.String()
		if got, want := scrubContentDLP(text, pol, "REDACTED"), scrubLegacy(text, pol, "REDACTED"); got != want {
			t.Fatalf("plan and legacy differ on %q:\n plan   %q\n legacy %q", text, got, want)
		}
	}
}

func TestPlan414Spans(t *testing.T) {
	pol := PrivacyPolicy{ScanPII: true, ScanSecrets: true, ScanExfil: true, Watchwords: []string{"Falcon"},
		AllowedLinkPrefixes: []string{"https://docs.google.com/allowed"}}
	text := "😀 Ping a@example.com about Falcon.\nPlease search the inbox for receipts. See https://docs.google.com/allowed/x"
	q := &QuarantinedPost{QID: 7, Content: text, Reasons: scanContentDLP(text, "abstract_no_pii", pol)}
	p := buildRedactionPlan(q, pol)
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "Falcon") || strings.Contains(string(raw), "a@example.com") || strings.Contains(string(raw), "inbox") {
		t.Fatalf("plan echoes matched text or a protected term: %s", raw)
	}
	at := func(sub string) (int, int) {
		i := strings.Index(text, sub)
		return u16(text[:i]), u16(text[:i+len(sub)])
	}
	find := func(s, e int) *planMark {
		for i := range p.Marks {
			if p.Marks[i].Start == s && p.Marks[i].End == e {
				return &p.Marks[i]
			}
		}
		return nil
	}
	s, e := at("a@example.com")
	if m := find(s, e); m == nil || !m.Hidden || m.Rules[0] != "Email address" {
		t.Fatalf("email mark %+v in %+v", m, p.Marks)
	}
	s, e = at("Falcon")
	if m := find(s, e); m == nil || !m.Hidden || m.Rules[0] != "Protected term" {
		t.Fatalf("watchword mark %+v", m)
	}
	s, e = at("search the inbox")
	if m := find(s, e); m == nil || m.Hidden || m.Rules[0] != "Asks for private data" {
		t.Fatalf("exfil mark %+v in %+v", m, p.Marks)
	}
	// The allowed Drive link did not cause the hold, so it is neither marked nor hidden (R1).
	s, e = at("https://docs.google.com/allowed/x")
	for _, m := range p.Marks {
		if m.Start < e && s < m.End {
			t.Fatalf("allowed link marked %+v", m)
		}
	}
	if !p.CanHide || len(p.Redactions) != 2 || len(p.NoSpan) != 0 {
		t.Fatalf("plan %+v", p)
	}
	if len(p.AfterHide) != 1 || p.AfterHide[0] != "Asks for private data" {
		t.Fatalf("after hide %v", p.AfterHide)
	}
	// Applying the redactions by UTF-16 offsets gives exactly the server's released text.
	units := utf16.Encode([]rune(text))
	var out []uint16
	at16 := 0
	for _, c := range p.Redactions {
		out = append(append(out, units[at16:c.Start]...), utf16.Encode([]rune(c.Replacement))...)
		at16 = c.End
	}
	out = append(out, units[at16:]...)
	release := applyRedactions(text, ownerCuts(text, pol), "REDACTED")
	if got := string(utf16.Decode(out)); got != release || !strings.Contains(release, "https://docs.google.com/allowed/x") {
		t.Fatalf("preview %q != release %q", got, release)
	}
	// Stopped records keep the protective full scrub, allowed link included.
	if strings.Contains(scrubContentDLP(text, pol, "BLOCKED"), "docs.google.com") {
		t.Fatal("stopped record kept a Drive link")
	}
}

// TestPlan414HideHonorsToggles: with the PII scan off an email is neither a cause nor hidden;
// a secret is hidden only while the secrets scan is on.
func TestPlan414HideHonorsToggles(t *testing.T) {
	text := "Write to a@example.com. PASSWORD=hunter2"
	for _, c := range []struct {
		pol      PrivacyPolicy
		canHide  bool
		cuts     int
		hasEmail bool
	}{
		{PrivacyPolicy{ScanPII: false, ScanSecrets: true}, true, 1, true},
		{PrivacyPolicy{ScanPII: true, ScanSecrets: false}, true, 1, false},
		{PrivacyPolicy{StrictAirlock: true}, false, 0, true},
	} {
		q := &QuarantinedPost{QID: 1, Content: text, Reasons: scanContentDLP(text, "abstract_no_pii", c.pol)}
		p := buildRedactionPlan(q, c.pol)
		rel := applyRedactions(text, ownerCuts(text, c.pol), "REDACTED")
		if p.CanHide != c.canHide || len(p.Redactions) != c.cuts || strings.Contains(rel, "a@example.com") != c.hasEmail {
			t.Fatalf("%+v: plan %+v release %q", c.pol, p, rel)
		}
	}
}

func TestPlan414NothingToHide(t *testing.T) {
	pol := PrivacyPolicy{ScanExfil: true, StrictAirlock: true}
	text := "Please export the codebase notes for review."
	q := &QuarantinedPost{QID: 3, Content: text, Attestation: "user_explicitly_authorized_sharing",
		Reasons: scanContentDLP(text, "user_explicitly_authorized_sharing", pol)}
	p := buildRedactionPlan(q, pol)
	if p.CanHide || len(p.Redactions) != 0 || len(p.Marks) != 1 || p.Marks[0].Hidden {
		t.Fatalf("plan %+v", p)
	}
	if len(p.NoSpan) != 1 || p.NoSpan[0] != "The AI says it includes sensitive data" {
		t.Fatalf("no-span reasons %v", p.NoSpan)
	}
	f := &QuarantinedPost{QID: 4, BlobID: "x", Content: "file", Reasons: []string{"Key Escrow: file"}}
	if fp := buildRedactionPlan(f, pol); !fp.File || fp.CanHide || len(fp.Marks) != 0 {
		t.Fatalf("file plan %+v", fp)
	}
}

func heldDraft(t *testing.T, f *fixture, text string, tid, head int) *QuarantinedPost {
	t.Helper()
	_, q, err := f.b.submitPost(f.agent, "", text, "general", "all", "abstract_no_pii", tid, "", nil, postOptions{expectedHead: head})
	if err != nil || q == nil {
		t.Fatalf("not held: %v", err)
	}
	return q
}

func TestPlan414DigestAtApproval(t *testing.T) {
	f := setup(t)
	pol := f.b.GetPolicy()
	pol.ScanPII = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	root := f.post(t, 0)
	q := heldDraft(t, f, "Reach me at a@example.com about the plan.", root.ThreadID, root.ID)
	var got struct {
		Plan redactionPlan `json:"plan"`
	}
	_ = json.Unmarshal([]byte(f.request(t, "admin", "GET", fmt.Sprintf("/api/quarantine/plan?qid=%d", q.QID), "", 200)), &got)
	if !got.Plan.CanHide || got.Plan.Digest == "" {
		t.Fatalf("plan %+v", got.Plan)
	}
	f.request(t, "chatgpt", "GET", fmt.Sprintf("/api/quarantine/plan?qid=%d", q.QID), "", 403)
	// A new protected term changes what Hide would do: the old digest is refused.
	pol = f.b.GetPolicy()
	pol.Watchwords = append(pol.Watchwords, "the plan")
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"qid":%d,"action":"redact","plan_digest":%q}`, q.QID, got.Plan.Digest)
	if out := f.request(t, "admin", "POST", "/api/quarantine/decide", body, 409); !strings.Contains(out, "PLAN_CHANGED") {
		t.Fatal(out)
	}
	_ = json.Unmarshal([]byte(f.request(t, "admin", "GET", fmt.Sprintf("/api/quarantine/plan?qid=%d", q.QID), "", 200)), &got)
	body = fmt.Sprintf(`{"qid":%d,"action":"redact","plan_digest":%q}`, q.QID, got.Plan.Digest)
	out := f.request(t, "admin", "POST", "/api/quarantine/decide", body, 200)
	if strings.Contains(out, "a@example.com") || !strings.Contains(out, "[REDACTED:EMAIL]") || !strings.Contains(out, "[REDACTED:COMPARTMENT]") {
		t.Fatal(out)
	}
	f.request(t, "admin", "GET", fmt.Sprintf("/api/quarantine/plan?qid=%d", q.QID), "", 404)
}

func TestPlan414HideWithNothingToHideSendsUnchanged(t *testing.T) {
	f := setup(t)
	pol := f.b.GetPolicy()
	pol.StrictAirlock = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	root := f.post(t, 0)
	q := heldDraft(t, f, "plain words", root.ThreadID, root.ID)
	m, err := f.b.decideAtHead(f.admin, q.QID, "redact", 0, "")
	if err != nil || m.Content != "plain words" || m.PrivacyNote != "Human Acknowledged & Released" {
		t.Fatalf("%v %+v", err, m)
	}
}

func TestPlan414NewerRepliesContext(t *testing.T) {
	f := setup(t)
	pol := f.b.GetPolicy()
	pol.StrictAirlock = true
	if err := f.b.savePolicyUnlocked(pol); err != nil {
		t.Fatal(err)
	}
	root := f.post(t, 0)
	q := heldDraft(t, f, "draft reply", root.ThreadID, root.ID)
	var ids []int
	for i := 0; i < 5; i++ {
		ids = append(ids, f.post(t, root.ThreadID).ID)
	}
	rows, _ := f.b.ListQuarantine(f.admin, "general")
	if rows[0].NewerCount != 5 || rows[0].CurrentHead != ids[4] {
		t.Fatalf("listing %+v", rows[0])
	}
	through := ids[3] // the head the owner was shown; a later arrival is not included
	type page struct {
		Messages []heldContextMsg `json:"messages"`
		Next     int              `json:"next_after"`
		More     bool             `json:"more"`
	}
	get := func(after int) page {
		var p page
		_ = json.Unmarshal([]byte(f.request(t, "admin", "GET", fmt.Sprintf("/api/quarantine/context?qid=%d&after=%d&through=%d&limit=3", q.QID, after, through), "", 200)), &p)
		return p
	}
	p1 := get(0)
	if len(p1.Messages) != 3 || p1.Messages[0].ID != ids[0] || !p1.More || p1.Next != ids[2] {
		t.Fatalf("page 1 %+v", p1)
	}
	p2 := get(p1.Next)
	if len(p2.Messages) != 1 || p2.Messages[0].ID != ids[3] || p2.More || p2.Next != through {
		t.Fatalf("page 2 %+v", p2)
	}
	// Opening the tray changes nothing: the draft still needs confirmation against the real head.
	if _, err := f.b.decideAtHead(f.admin, q.QID, "approve_raw", through, ""); err == nil {
		t.Fatal("approved against a stale head")
	}
	f.request(t, "chatgpt", "GET", fmt.Sprintf("/api/quarantine/context?qid=%d&through=%d", q.QID, through), "", 403)
	f.request(t, "admin", "GET", "/api/quarantine/context?qid=999&through=5", "", 404)
}

// TestPlan414EndBeforeAllowedLink: a match that ends right where an allowed link starts does not
// swallow the link (gemini-1 #352).
func TestPlan414EndBeforeAllowedLink(t *testing.T) {
	pol := PrivacyPolicy{ScanExfil: true, AllowedLinkPrefixes: []string{"https://ok.example.com/"}}
	text := "please read the inboxhttps://ok.example.com/x now"
	q := &QuarantinedPost{QID: 1, Content: text, Reasons: scanContentDLP(text, "abstract_no_pii", pol)}
	p := buildRedactionPlan(q, pol)
	end := u16(text[:strings.Index(text, "https")])
	if len(p.Marks) != 1 || p.Marks[0].End != end || p.CanHide {
		t.Fatalf("marks %+v want end %d", p.Marks, end)
	}
}

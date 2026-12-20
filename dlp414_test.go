package main

import (
	"encoding/json"
	"math"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestDLP414TokenContrast: highlight and preview colours keep text at 4.5:1 on their own fill
// and the underline at 3:1 on the page surfaces, dark and light.
func TestDLP414TokenContrast(t *testing.T) {
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	i, j := strings.Index(page, "/*DLP414-TOKENS-BEGIN*/"), strings.Index(page, "/*DLP414-TOKENS-END*/")
	if i < 0 || j < i {
		t.Fatal("token block missing")
	}
	block := page[i:j]
	k := strings.Index(block, "prefers-color-scheme:light")
	parse := func(s, pre string) map[string]string {
		m := map[string]string{}
		for _, x := range regexp.MustCompile(`--`+pre+`([a-z-]+):(#[0-9a-fA-F]{6})`).FindAllStringSubmatch(s, -1) {
			m[x[1]] = x[2]
		}
		return m
	}
	ti, tj := strings.Index(page, "/*UX412-TOKENS-BEGIN*/"), strings.Index(page, "/*UX412-TOKENS-END*/")
	tok := page[ti:tj]
	tk := strings.Index(tok, "prefers-color-scheme:light")
	ratio := func(a, b string) float64 {
		x, y := hexLum(t, a), hexLum(t, b)
		return (math.Max(x, y) + 0.05) / (math.Min(x, y) + 0.05)
	}
	for name, th := range map[string][2]map[string]string{
		"dark":  {parse(block[:k], ""), parse(tok[:tk], "ux-")},
		"light": {parse(block[k:], ""), parse(tok[tk:], "ux-")},
	} {
		d, u := th[0], th[1]
		for _, p := range [][2]string{{"dlp-ink", "dlp-bg"}, {"dlp-cut-ink", "dlp-cut-bg"}} {
			if r := ratio(d[p[0]], d[p[1]]); d[p[0]] == "" || r < 4.5 {
				t.Errorf("%s: %s on %s is %.2f:1", name, p[0], p[1], r)
			}
		}
		for _, surf := range []string{"surface", "raised", "bg"} {
			for _, line := range []string{"dlp-line", "tray-line"} {
				if r := ratio(d[line], u[surf]); r < 3 {
					t.Errorf("%s: %s on %s is %.2f:1", name, line, surf, r)
				}
			}
		}
	}
}

// TestDLP414HelpersInNode: the browser slices content by the server's UTF-16 ranges and builds
// the same text the server releases, with emoji and out-of-range input handled.
func TestDLP414HelpersInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	i, j := strings.Index(page, "/*DLP414-BEGIN*/"), strings.Index(page, "/*DLP414-END*/")
	if i < 0 || j < i {
		t.Fatal("helper block missing")
	}
	pol := PrivacyPolicy{ScanPII: true, ScanExfil: true}
	text := "😀 mail a@example.com 👍🏽 then read the inbox, call 415-555-0100."
	p := buildRedactionPlan(&QuarantinedPost{QID: 1, Content: text, Reasons: scanContentDLP(text, "abstract_no_pii", pol)}, pol)
	want := applyRedactions(text, ownerCuts(text, pol), "REDACTED")
	plan, _ := jsonString(p)
	script := page[i:j] + `
const plan=` + plan + `, text=` + jsString(text) + `;
const pieces=DLP414.pieces(text,plan.marks).filter(p=>p.mark>=0).map(p=>p.text);
const red=DLP414.redacted(text,plan.redactions).map(p=>p.text).join("");
const odd=DLP414.pieces("abc",[{start:2,end:9},{start:1,end:2}]).map(p=>p.text+":"+p.mark).join(",");
console.log(JSON.stringify({pieces,red,odd}));`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	s := string(out)
	for _, w := range []string{`"a@example.com"`, `"read the inbox"`, `"415-555-0100"`, `"odd":"ab:-1,c:0"`} {
		if !strings.Contains(s, w) {
			t.Errorf("node output %s lacks %s", s, w)
		}
	}
	if !strings.Contains(s, `"red":`+jsString(want)) {
		t.Errorf("browser preview differs from release:\n%s\nwant %s", s, want)
	}
}

func jsonString(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

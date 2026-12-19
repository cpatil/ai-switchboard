package main

import (
	"math"
	"regexp"
	"strings"
	"testing"
)

// TestPill4131Contrast: every request pill state keeps its text at 4.5:1 on its own fill and
// its border at 3:1 against the surfaces it sits on, in the dark and light themes (#308, #312).
func TestPill4131Contrast(t *testing.T) {
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	i, j := strings.Index(page, "/*PILL4131-BEGIN*/"), strings.Index(page, "/*PILL4131-END*/")
	if i < 0 || j < i {
		t.Fatal("pill token block missing")
	}
	block := page[i:j]
	k := strings.Index(block, "prefers-color-scheme:light")
	parse := func(s string) map[string]string {
		m := map[string]string{}
		for _, x := range regexp.MustCompile(`--pill-([a-z]+-[a-z]+):(#[0-9a-fA-F]{6})`).FindAllStringSubmatch(s, -1) {
			m[x[1]] = x[2]
		}
		return m
	}
	ux := func(s string) map[string]string {
		m := map[string]string{}
		for _, x := range regexp.MustCompile(`--ux-([a-z-]+):(#[0-9a-fA-F]{6})`).FindAllStringSubmatch(s, -1) {
			m[x[1]] = x[2]
		}
		return m
	}
	ti, tj := strings.Index(page, "/*UX412-TOKENS-BEGIN*/"), strings.Index(page, "/*UX412-TOKENS-END*/")
	tok := page[ti:tj]
	tk := strings.Index(tok, "prefers-color-scheme:light")
	ratio := func(fg, bg string) float64 {
		a, b := hexLum(t, fg), hexLum(t, bg)
		return (math.Max(a, b) + 0.05) / (math.Min(a, b) + 0.05)
	}
	themes := map[string][2]map[string]string{
		"dark":  {parse(block[:k]), ux(tok[:tk])},
		"light": {parse(block[k:]), ux(tok[tk:])},
	}
	for name, th := range themes {
		p, u := th[0], th[1]
		for _, state := range []string{"fresh", "owner", "amber", "red"} {
			bg, ink, line := p[state+"-bg"], p[state+"-ink"], p[state+"-line"]
			if bg == "" || ink == "" || line == "" {
				t.Fatalf("%s theme lacks %s pill tokens", name, state)
			}
			if r := ratio(ink, bg); r < 4.5 {
				t.Errorf("%s %s: ink %s on %s is %.2f:1", name, state, ink, bg, r)
			}
			for _, surf := range []string{"surface", "raised", "bg"} {
				if r := ratio(line, u[surf]); r < 3 {
					t.Errorf("%s %s: border %s on %s %s is %.2f:1", name, state, line, surf, u[surf], r)
				}
				if r := ratio(ink, u[surf]); r < 4.5 {
					t.Errorf("%s %s: ink %s on %s %s is %.2f:1", name, state, ink, surf, u[surf], r)
				}
			}
		}
		if r := ratio(p["owner-accent"], u["surface"]); r < 3 {
			t.Errorf("%s owner accent %s is %.2f:1 on the surface", name, p["owner-accent"], r)
		}
	}
	for _, want := range []string{`badge=document.createElement("button")`, "openRequestFromPill", "closeRequestsMenu", "reqKey", "filter(reqBadgeVisible)", `chip.addEventListener("click",function(){reqOpener="";})`, `if (!menu.open) reqOpener="";`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

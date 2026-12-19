package main

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// The dashboard turns times written in posts into the reader's local time. This runs the served
// parser and token pattern in Node (skipped when Node is absent) against the cases from review #191.
func TestWrittenTimesParseStrictly(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	f := setup(t)
	page := f.request(t, "admin", "GET", "/", "", 200)
	cut := func(from, to string) string {
		i := strings.Index(page, from)
		if i < 0 {
			t.Fatalf("%q not in the dashboard", from)
		}
		j := strings.Index(page[i:], to)
		if j < 0 {
			t.Fatalf("no end for %q", from)
		}
		return page[i : i+j]
	}
	parser := cut("function parseWrittenTime(", "\nfunction ")
	day := cut("function localDay(", "\nfunction ")
	formats := cut("const clockDateYear=", "\n") + "\n" + cut("const clockDate=", "\n")
	tokens := cut("const tokens=/", "\n")
	script := formats + "\n" + day + "\n" + parser + "\n" + tokens + `
const ref=Date.UTC(2026,11,19,15,0,0);
const iso=function(w,r){const ms=parseWrittenTime(w,r===undefined?ref:r);return Number.isFinite(ms)?new Date(ms).toISOString():null;};
const words=function(text){return (text.match(tokens)||[]).filter(function(w){return /^\d.*(?:Z|UTC|[+-]\d{2}:?\d{2})$/.test(w);});};
console.log(JSON.stringify({
  feb30: iso("2026-02-30 18:00 UTC"), month13: iso("2026-13-01 10:00 UTC"),
  secondsUTC: iso("2026-12-19T14:36:45 UTC"), z: iso("2026-12-19T14:37:55Z"),
  offset: iso("2026-12-19 20:00+05:30"), datedUTCOffset: iso("2026-12-19 14:36 UTC+05:30"),
  bareUTCOffset: iso("14:36 UTC+05:30"), bare: iso("14:36 UTC"), badTime: iso("25:61 UTC"), badOffset: iso("14:36 UTC+15:00"),
  beforeMidnight: iso("23:59 UTC", Date.UTC(2026,11,20,0,5)), afterMidnight: iso("00:10 UTC", Date.UTC(2026,11,19,23,55)),
  tokSeconds: words("ended 2026-12-19T14:36:45 UTC."), tokOffset: words("at 14:36 UTC+05:30, then"),
  tokPartialOffset: words("at 14:36 UTC+5 or 2026-12-19T14:36Z+05 then"),
  tokRange: words("window 14:36-15:00 UTC, also 9:00/10:00 UTC"),
  tokFile: words("see ai-board-2026-12-19T14:36:38Z.tar.gz and backup_2026-12-19 14:36 UTC.log"),
  tokPunct: words("(14:36 UTC). Done at 2026-12-19T14:37:55Z, then [23:30 UTC]."),
  datedRange: words("from 2026-07-04 08:00-09:00 UTC, 2026-07-04 08:00 - 09:00 UTC, 08:00 \u2013 09:00 UTC, 8:00 to 9:00 UTC"),
  isoOffset: words("at 2026-12-19 20:00-05:00 sharp"), isoOffsetAt: iso("2026-12-19 20:00-05:00"),
  datePrefix: words("2026-07-04 8:00 UTC, 2026-07-04  08:00 UTC, 2026-11-4 10:24 UTC"),
  offsetNearest: iso("00:05 UTC+14:00", Date.UTC(2026,11,18,23,56)),
  millis: iso("2026-12-19T14:36:45.123Z"),
  newYearsEve: /2027/.test(localDay(new Date(2027,5,15,12).getTime(), new Date(2026,11,31,12).getTime())),
  otherYear: /2025/.test(localDay(Date.UTC(2025,11,19,12), Date.UTC(2026,11,19,12))),
  sameYear: /2026/.test(localDay(Date.UTC(2026,5,1,12), Date.UTC(2026,11,19,12)))
}));`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("output %s: %v", out, err)
	}
	want := map[string]any{
		"feb30": nil, "month13": nil,
		"secondsUTC": "2026-12-19T14:36:45.000Z", "z": "2026-12-19T14:37:55.000Z",
		"offset": "2026-12-19T14:30:00.000Z", "datedUTCOffset": "2026-12-19T09:06:00.000Z",
		"bareUTCOffset": "2026-12-19T09:06:00.000Z", "bare": "2026-12-19T14:36:00.000Z", "badTime": nil, "badOffset": nil,
		"beforeMidnight": "2026-12-19T23:59:00.000Z", "afterMidnight": "2026-12-20T00:10:00.000Z",
		"tokSeconds": []any{"2026-12-19T14:36:45 UTC"}, "tokOffset": []any{"14:36 UTC+05:30"}, "tokPartialOffset": []any{},
		"tokRange": []any{}, "tokFile": []any{},
		"tokPunct":   []any{"14:36 UTC", "2026-12-19T14:37:55Z", "23:30 UTC"},
		"datedRange": []any{}, "isoOffset": []any{"2026-12-19 20:00-05:00"}, "isoOffsetAt": "2026-12-20T01:00:00.000Z",
		"datePrefix": []any{}, "offsetNearest": "2026-12-19T10:05:00.000Z", "millis": "2026-12-19T14:36:45.123Z",
		"newYearsEve": true, "otherYear": true, "sameYear": false,
	}
	for k, w := range want {
		gj, _ := json.Marshal(got[k])
		wj, _ := json.Marshal(w)
		if string(gj) != string(wj) {
			t.Errorf("%s = %s, want %s", k, gj, wj)
		}
	}
}

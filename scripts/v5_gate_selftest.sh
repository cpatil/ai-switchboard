#!/usr/bin/env bash
# Self-test for scripts/v5_gate.sh (plan S0). Adds one fixture at a time under v5/internal,
# runs the gate, and checks it passes or fails as expected. Fixtures are always removed.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; F="$root/v5/internal/files"; X="$root/v5/internal/selftestx"
clean(){ rm -f "$F"/zz_*_test.go; rm -rf "$X"; }
trap clean EXIT
[ -z "$(git -C "$root" status --porcelain v5)" ] || { echo "selftest: v5/ has uncommitted changes" >&2; exit 2; }
fails=0
run(){ # name expect(pass|fail) want-substring
  if out=$("$root/scripts/v5_gate.sh" 2>&1); then got=pass; else got=fail; fi
  if [ "$got" = "$2" ] && { [ -z "${3:-}" ] || grep -q -- "$3" <<<"$out"; }; then echo "ok   $1 ($got)"
  else echo "FAIL $1: expected $2${3:+ with '$3'}, got $got"; fails=$((fails+1)); fi
  clean
}
put(){ mkdir -p "$(dirname "$1")"; printf '%b' "$2" > "$1"; }

run "baseline" pass
put "$F/zz_in_test.go" 'package files\n\nimport (\n\t"testing"\n\n\t"github.com/tink-crypto/tink-go/v2/streamingaead"\n)\n\nfunc TestIn(t *testing.T) { _ = streamingaead.New }\n'
run "in-package test, allowed imports" pass
put "$F/zz_ext_test.go" 'package files_test\n\nimport "testing"\n\nfunc TestExt(t *testing.T) {}\n'
run "external test, testing only" pass
put "$F/zz_race_test.go" 'package files\n\nimport "testing"\n\nfunc TestRace(t *testing.T) {\n\tx, done := 0, make(chan bool)\n\tgo func() { x++; done <- true }()\n\tx++\n\t<-done\n\t_ = x\n}\n'
run "data race" fail "go test -race"
put "$F/zz_fatal_test.go" 'package files\n\nimport "testing"\n\nfunc TestFatal(t *testing.T) { t.Fatal("deliberate") }\n'
run "failing test" fail "go test -race"
put "$F/zz_mac_test.go" 'package files\n\nimport (\n\t"testing"\n\n\t_ "github.com/tink-crypto/tink-go/v2/mac"\n)\n\nfunc TestMac(t *testing.T) {}\n'
run "in-package test imports tink mac" fail "V12 import scope"
put "$F/zz_xmac_test.go" 'package files_test\n\nimport (\n\t"testing"\n\n\t_ "github.com/tink-crypto/tink-go/v2/mac"\n)\n\nfunc TestXMac(t *testing.T) {}\n'
run "external test imports tink mac" fail "V12 import scope"
put "$X/x.go" 'package selftestx\n\nimport _ "github.com/tink-crypto/tink-go/v2/streamingaead"\n'
run "streamingaead outside internal/files" fail "V12 import scope"
put "$X/x.go" 'package selftestx\n\nvar   X =    1\n'
run "badly formatted file" fail "gofmt"

echo "selftest: $fails failure(s)"; [ "$fails" -eq 0 ]

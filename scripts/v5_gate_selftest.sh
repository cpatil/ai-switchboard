#!/usr/bin/env bash
# Self-test for scripts/v5_gate.sh (plan S0). Runs entirely in a throwaway clone of the
# committed HEAD: it adds one fixture at a time there, runs the gate, and checks it passes or
# fails as expected. It never writes to, or deletes from, the checkout it was started in (#785).
set -uo pipefail
src="$(cd "$(dirname "$0")/.." && pwd)"
# Fail closed: the clone tests HEAD, so refuse when git can't say the tree matches HEAD.
if ! st=$(git -C "$src" status --porcelain -- v5 scripts 2>&1); then
  echo "selftest: cannot read git status: $st" >&2; exit 2
fi
[ -z "$st" ] || { echo "selftest: v5/ or scripts/ differ from HEAD; commit first (nothing was changed)" >&2; exit 2; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/v5-selftest.XXXXXX") || { echo "selftest: no temp dir" >&2; exit 2; }
# The trap is set only now, and removes only the directory this run created.
trap 'rm -rf -- "$tmp"' EXIT
git clone -q --no-hardlinks -- "$src" "$tmp/repo" || { echo "selftest: clone failed" >&2; exit 2; }
root="$tmp/repo"; F="$root/v5/internal/files"; X="$root/v5/internal/selftestx"
clean(){ git -C "$root" checkout -q -- . && git -C "$root" clean -qfdx -- v5; }
fails=0
run(){ # name expect(pass|fail) want-substring
  if out=$("$root/scripts/v5_gate.sh" 2>&1); then got=pass; else got=fail; fi
  if [ "$got" = "$2" ] && { [ -z "${3:-}" ] || grep -q -- "$3" <<<"$out"; }; then echo "ok   $1 ($got)"
  else echo "FAIL $1: expected $2${3:+ with '$3'}, got $got"; fails=$((fails+1)); fi
  clean || { echo "selftest: could not reset the clone" >&2; exit 2; }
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

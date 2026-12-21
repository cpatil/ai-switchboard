#!/usr/bin/env bash
# v5 gate (plan S0): run from the repo root before every v5 commit and review.
# Every step must pass; nothing falls back to a weaker check.
set -euo pipefail
cd "$(dirname "$0")/../v5"
export GOTOOLCHAIN=go1.27.5 CGO_ENABLED=0
fail(){ echo "GATE FAIL: $*" >&2; exit 1; }
listset(){ grep -v '^#' "$1" | sed '/^$/d' | sort; }
linux(){ GOOS=linux GOARCH=amd64 "$@"; }

# 1. Pinned toolchain, and its own gofmt.
[ "$(go version | awk '{print $3}')" = go1.27.5 ] || fail "toolchain is not go1.27.5"
GOFMT="$(go env GOROOT)/bin/gofmt"
out=$("$GOFMT" -l .); [ -z "$out" ] || fail "gofmt: $out"

# 2. Vet (host and linux/amd64).
go vet ./...
linux go vet ./...

# 3. Tests with the race detector. A failure fails the gate; there is no fallback.
CGO_ENABLED=1 go test -race -count=1 ./... || fail "go test -race"

# 4. CGO-off linux/amd64 build.
linux go build -trimpath -buildvcs=false ./...

# 5. The whole selected module graph equals the reviewed list.
have=$(go list -m -f '{{if not .Main}}{{.Path}} {{.Version}}{{end}}' all | sed '/^$/d' | sort)
[ "$have" = "$(listset required-modules.txt)" ] || fail "module graph differs from required-modules.txt:
$(diff <(listset required-modules.txt) <(echo "$have") || true)"

# 6. Modules compiled into linux/amd64 binaries, test binaries included, equal the allowed list.
have=$(linux go list -test -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}' ./... | sed '/^$/d' | sort -u)
[ "$have" = "$(listset allowed-modules.txt)" ] || fail "linked modules differ from allowed-modules.txt:
$(diff <(listset allowed-modules.txt) <(echo "$have") || true)"

# 7. V12 scope: only internal/files may import outside the standard library and this module,
#    and only Tink's streamingaead and keyset packages.
mod=$(go list -m)
#    Plain go list (not -test): -test adds synthetic test-main packages whose bracketed
#    names would be read as imports. Imports, TestImports and XTestImports cover both test styles.
bad=$(linux go list -f '{{.ImportPath}}|{{join .Imports " "}} {{join .TestImports " "}} {{join .XTestImports " "}}' ./... | STD="$(linux go list std)" python3 -I -c '
import os, sys
mod = sys.argv[1]
std = set(os.environ["STD"].split())
ok = {"github.com/tink-crypto/tink-go/v2/streamingaead", "github.com/tink-crypto/tink-go/v2/keyset"}
for line in sys.stdin:
    pkg, imps = line.rstrip("\n").split("|", 1)
    for i in imps.split():
        if i in std or i == mod or i.startswith(mod + "/") or i == "C":
            continue
        if pkg == mod + "/internal/files" and i in ok:
            continue
        print(pkg, "imports", i)
' "$mod" | sort -u)
[ -z "$bad" ] || fail "V12 import scope:
$bad"

# 8. Module checksums.
go mod verify >/dev/null

# 9. Known vulnerabilities, for the linux/amd64 build. Output is shown on failure.
#    The tool is built for this machine; the scan targets linux/amd64.
vt=$(mktemp -d); trap 'rm -rf "$vt"' EXIT
GOBIN="$vt" go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
#    Package level, not symbol level: govulncheck v1.11.0 cannot build call graphs for
#    go1.27 generic methods. Package level is stricter: any advisory in an imported package fails.
"$vt/govulncheck" -scan package ./... > "$vt/out" 2>&1 || { cat "$vt/out"; fail "govulncheck (packages, host)"; }
linux "$vt/govulncheck" -scan package ./... > "$vt/out" 2>&1 || { cat "$vt/out"; fail "govulncheck (packages, linux/amd64)"; }
#    Module level: every module in the graph, imported or not, against vuln.go.dev directly
#    (govulncheck -scan module missed known x/crypto advisories in testing).
python3 -I ../scripts/v5_vulndb.py required-modules.txt || fail "vulndb (modules)"

# 10. Publication check from the repo root.
(cd .. && python3 -I scripts/check_publication.py | tail -1)
echo "GATE OK"

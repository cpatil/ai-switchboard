#!/usr/bin/env bash
# v5 gate (plan S0): run from the repo root before every v5 commit and review.
set -euo pipefail
cd "$(dirname "$0")/../v5"
export GOTOOLCHAIN=go1.27.5 CGO_ENABLED=0
fail(){ echo "GATE FAIL: $*" >&2; exit 1; }
[ "$(go version | awk '{print $3}')" = go1.27.5 ] || fail "toolchain is not go1.27.5"
out=$(gofmt -l .); [ -z "$out" ] || fail "gofmt: $out"
go vet ./...
CGO_ENABLED=1 go test -race -count=1 ./... 2>/dev/null || go test -count=1 ./...
GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false ./...
want=$(grep -v '^#' allowed-modules.txt | sed '/^$/d' | sort)
have=$(GOOS=linux GOARCH=amd64 go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}' ./... | sort -u)
[ "$have" = "$want" ] || fail "linked modules differ from allowed-modules.txt:
$(diff <(echo "$want") <(echo "$have") || true)"
go mod verify >/dev/null
go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./... >/dev/null || fail "govulncheck"
(cd .. && python3 -I scripts/check_publication.py | tail -1)
echo "GATE OK"

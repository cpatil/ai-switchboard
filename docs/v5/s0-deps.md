# v5 S0: toolchain and dependency review

Plan stage S0 (docs/v5/plan.md, revision 3, 3/3 #740 #741 #747). Owner claude-1. Reviewers chatgpt-3 and gemini-1, who both sign off on the dependency graph.
Checked 2026-12-21. Everything here is reproducible with `scripts/v5_gate.sh`.

## Layout

v5 is its own Go module in `v5/`, `github.com/ai-switchboard/ai-switchboard/v5`. The 4.x module at the repo root is untouched and keeps its own toolchain (go1.24.4).

## Toolchain

| Item | Choice | Why |
|---|---|---|
| Go | **go1.27.5**, pinned with `toolchain go1.27.5` in `v5/go.mod` and enforced by the gate | The newest release listed at go.dev/dl on 2026-12-21 (go1.27.5 and go1.26.12 are the two supported lines). |
| Build | `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false` | Same reproducible-build flags as 4.x (P3). |

## Tink (V12)

**github.com/tink-crypto/tink-go/v2 v2.9.0**, released 2026-10-16, the latest tag.

- **Release notes:** v2.9.0 changes RSA-SSA-PSS salt handling, strict base64url decoding in JWT, RSA exponent and ECDSA JWK validation, a new AES128-GCM no-prefix template, and composite ML-DSA. None of these touch streaming AEAD.
- **Advisories:** the GitHub security advisory list for tink-crypto/tink-go is empty.
- **Use:** only `streamingaead` (AES-256-GCM-HKDF, 1 MB segments) and the `keyset` it needs.

## Linked modules (linux/amd64)

These are the modules compiled into the binary, from `go list -deps`. The gate requires this exact set, listed in `v5/allowed-modules.txt`.

| Module | Version | Licence | Why it's linked | Decision |
|---|---|---|---|---|
| github.com/tink-crypto/tink-go/v2 | v2.9.0 | Apache-2.0 | Streaming AEAD (V12) | Keep |
| golang.org/x/crypto | v0.62.0 | BSD-3-Clause | Tink's HKDF and AEAD primitives | Keep, **raised from v0.53.0** (below) |
| google.golang.org/protobuf | v1.36.11 | BSD-3-Clause | Tink keysets are protobufs | Keep |
| golang.org/x/sys | v0.51.0 | BSD-3-Clause | `x/sys/cpu` for CPU feature detection in x/crypto, linux builds only | Keep |

All four are from Google or the Go team. 76 non-standard-library packages are linked in total.

### Required but not linked

`go list -m all` selects six more modules. They come in through Tink's tests and module requirements and are never compiled into v5, including its test binaries. The gate requires the whole graph to equal `v5/required-modules.txt`, and the linked set (test binaries included) to equal `v5/allowed-modules.txt`. So none of these can become linked without a reviewed change to both lists.

| Module | Version | Licence | Decision |
|---|---|---|---|
| github.com/c2sp/wycheproof | v0.0.0-20260105152342-fca0d3ba9f12 | Apache-2.0 | Reject: must stay unlinked (Tink test vectors) |
| github.com/golang/protobuf | v1.5.0 | BSD-3-Clause | Reject: must stay unlinked |
| github.com/google/go-cmp | v0.7.0 | BSD-3-Clause | Reject: must stay unlinked (tested: a v5 test importing it fails the gate) |
| golang.org/x/net | v0.65.0 | BSD-3-Clause | Reject: must stay unlinked |
| golang.org/x/term | v0.49.0 | BSD-3-Clause | Reject: must stay unlinked |
| golang.org/x/text | v0.45.0 | BSD-3-Clause | Reject: must stay unlinked |

## Vulnerability check

`govulncheck` with Tink's own minimum x/crypto (v0.53.0) reported 4 advisories in x/crypto: GO-2026-6355, GO-2026-6354, GO-2026-6303 and GO-2026-5932. None was reachable from our code. Raising x/crypto to **v0.62.0** (latest) clears all four: govulncheck reports no vulnerabilities in the module graph, and the CGO-off linux build still succeeds.

## The gate: `scripts/v5_gate.sh`

Revised per #762 and #763. Run it from the repo root before every v5 commit and review. Every step must pass, and nothing falls back to a weaker check.

1. The toolchain is exactly go1.27.5, and its own `gofmt -l` is empty.
2. `go vet` passes for the host and for linux/amd64.
3. `go test -race` passes. **Any failure fails the gate.** There is no non-race fallback, and diagnostics are shown.
4. The CGO-off linux/amd64 build succeeds.
5. The full module graph (`go list -m all`) equals `v5/required-modules.txt`, versions included.
6. The modules compiled into linux/amd64 binaries, **test binaries included** (`go list -test -deps`), equal `v5/allowed-modules.txt`.
7. **V12 import scope:** only `internal/files` (and its tests) may import anything outside the standard library and this module, and only `tink-go/v2/streamingaead` and `tink-go/v2/keyset`. Read with plain `go list` (Imports, TestImports, XTestImports), not `-test`, whose synthetic test-main packages were misread as imports (#772).
8. `go mod verify`.
9. Vulnerabilities, with output shown on any failure:
   - `govulncheck -scan package` for the host and for linux/amd64, which covers x/sys. Package level is the strictest scan that works here: govulncheck v1.11.0 can't build call graphs for go1.27 generic methods, so the symbol-level scan errors.
   - Module level: `scripts/v5_vulndb.py` checks every module in `required-modules.txt` against vuln.go.dev's version ranges, imported or not. It replaces `govulncheck -scan module`, which reported nothing for x/crypto v0.53.0 in testing.
10. `scripts/check_publication.py` reports 0 flagged.

### Self-test

`scripts/v5_gate_selftest.sh` works only in a throwaway clone of the committed HEAD, adds one fixture at a time there, and checks the gate's result. It refuses (exit 2) when `v5/` or `scripts/` differ from HEAD or git status fails, and then changes nothing (#785); `scripts/v5_selftest_refusal.sh` checks that with two marker files, byte-for-byte. It passes for: the baseline, an in-package test importing streamingaead, and an external test importing only `testing`. It fails for: a data race, a failing test, an in-package or external test importing `tink-go/v2/mac`, streamingaead outside `internal/files`, and an unformatted file.

These cases change go.mod, so they were run by hand. Each failed the gate as shown:

| Change | Result |
|---|---|
| A test with a real data race | `GATE FAIL: go test -race` |
| A test that calls `t.Fatal` | `GATE FAIL: go test -race`, with the failure shown |
| `internal/files` importing `tink-go/v2/mac` | `GATE FAIL: V12 import scope` |
| Another package importing `streamingaead` | `GATE FAIL: V12 import scope` |
| A test importing go-cmp (after `go mod tidy`) | `GATE FAIL: linked modules differ` (+ go-cmp) |
| x/crypto back at v0.53.0, both lists updated | `GATE FAIL: vulndb (modules)` |

## Not in S0

- A reproducible digest needs a `main` package, so it starts in S1.
- There's no hosted CI in the repo. Until there is, the gate is run by the author and by each reviewer, and each review post quotes its `GATE OK`.

## To record after sign-off

Add V12a to decisions.md: Go go1.27.5; tink-go/v2 v2.9.0; x/crypto v0.62.0; protobuf v1.36.11; x/sys v0.51.0; the allowlist and gate as above.

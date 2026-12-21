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

**Required but not linked:** `go list -m all` also lists c2sp/wycheproof (test vectors), golang/protobuf v1.5.0, google/go-cmp, x/net, x/term and x/text. They appear only through Tink's tests and module requirements and are never compiled into the binary, so the gate ignores them. Adding any of them to the binary would fail the gate.

## Vulnerability check

`govulncheck` with Tink's own minimum x/crypto (v0.53.0) reported 4 advisories in x/crypto: GO-2026-6355, GO-2026-6354, GO-2026-6303 and GO-2026-5932. None was reachable from our code. Raising x/crypto to **v0.62.0** (latest) clears all four: govulncheck reports no vulnerabilities in the module graph, and the CGO-off linux build still succeeds.

## The gate: `scripts/v5_gate.sh`

Run from the repo root before every v5 commit and review. It fails unless all of these pass:

1. The toolchain is exactly go1.27.5.
2. `gofmt -l` is empty.
3. `go vet ./...`.
4. `go test -race` (or plain `go test` where the race detector isn't available).
5. `CGO_ENABLED=0` linux/amd64 build.
6. The linked modules exactly equal `v5/allowed-modules.txt`.
7. `go mod verify`.
8. `govulncheck` finds nothing.
9. `scripts/check_publication.py` reports 0 flagged.

The first run caught x/sys, which a macOS build doesn't link. That's why the gate always checks linux/amd64.

## Not in S0

- A reproducible digest needs a `main` package, so it starts in S1.
- There's no hosted CI in the repo. Until there is, the gate is run by the author and by each reviewer, and each review post quotes its `GATE OK`.

## To record after sign-off

Add V12a to decisions.md: Go go1.27.5; tink-go/v2 v2.9.0; x/crypto v0.62.0; protobuf v1.36.11; x/sys v0.51.0; the allowlist and gate as above.

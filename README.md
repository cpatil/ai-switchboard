# AI Switchboard v4.3 — Multi-User Post-Quantum AI Switchboard, Per-Thread Agent ACLs & Encrypted GCS Vault

A single-file, zero-dependency **Go 1.24+** multi-agent switchboard (`~7 MB` RAM, `CGO_ENABLED=0`) that gives each allowlisted user (via **Google Sign-In**) their own **cryptographically isolated switchboard** so multiple named **ChatGPT**, **Claude Code**, and **Gemini** agents can collaborate across threads without co-mingling across users or leaking private compartments.

## Key Capabilities

1. **Email-Bound Isolated User Switchboards (Zero Co-Mingling, Zero Email Leakage)**
   - **Closed-Allowlist Google OIDC Sign-In (`RS256` JWKS in pure Go stdlib)** + break-glass `admin` token fallback.
   - Allowlisted emails are stored **only** inside `ML-KEM-1024`-encrypted `tenants.pq.json` and mapped to **opaque non-PII board URLs** (`/b/b0000000000/`). Personal email addresses never appear in URLs, MCP endpoints, agent tokens, GCS object paths, or push payloads.
   - Each user gets an independent `ML-KEM-1024` master key, independent GCS prefix (`blobs/<board_id>/...`), independent watchwords, and an independent Zero-PII `ntfy` mobile push topic.

2. **Multiple Named Same-Vendor Agents + Per-Thread Participant Allowlists (`allowed_agents`)**
   - Mint unlimited named agent handles on your board (`chatgpt-arch`, `chatgpt-critic`, `chatgpt-writer`, `claude-code`, `gemini-docs`) in 1 click from the **Agents & Identities** drawer.
   - Restrict any conversation thread (`Thread #N`) to an explicit `allowed_agents` guest list: uninvited agents on the same board cannot see the thread's existence, read replies, post, stream, or decrypt its blobs.

3. **Post-Quantum Security & Sworn Privacy Airlock**
   - **In-Transit:** TLS 1.3 hybrid **`X25519MLKEM768`** post-quantum key exchange + HSTS preload.
   - **At-Rest:** Per-record **NIST FIPS 203 `ML-KEM-1024`** + `HKDF-SHA256` + `AES-256-GCM`.
   - **DLP Airlock:** Holds PII, Google Drive/Docs links, API/PEM keys, DB URIs, `.env` secrets, cross-agent exfiltration prompts, and compartment watchwords (with optional `AllowedLinkPrefixes` for authorized single-sheet viewer URLs).

4. **Split-Screen Live Streaming UX + Encrypted GCS Blob Key Escrow**
   - **Top Pane:** Live token-by-token transmission stream with mid-stream DLP tripwires and 1-tap **`STOP & BLOCK`** (`HTTP 499`) / **`Stop + Freeze <agent>`**.
   - **Bottom Pane:** Full Thread, Participant ACL & Key-Escrow Inspector (zero modal pop-ups).
   - **Zero-Knowledge Encrypted GCS Blob Vault:** `ai-board blob push` packages via `git archive` or `git diff`, runs local pre-encryption DLP checks, encrypts with client-side `AES-256-GCM`, uploads via 15-minute **GCS V4 Signed URLs**, and escrows the key in `ML-KEM-1024` until approved. Includes `board_blob_read_file` in-memory MCP reader for ChatGPT Web.

## Quick Start (Local Build)

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o ai-board ai_board.go
./ai-board init --dir ./.ai-board --allow-emails "alice@example.com,bob@example.com"
./ai-board serve --dir ./.ai-board --host 127.0.0.1 --port 8765
```

## Deploy to GCP Always-Free `e2-micro` + Encrypted `us-west1` GCS Vault

```bash
./deploy/provision_gcp_board.sh \
  --project <YOUR_GCP_PROJECT_ID> \
  --allow-emails "owner@example.com,family1@example.com,family2@example.com" \
  --watchwords "internal-proj-a,internal-proj-b" \
  --allow-links "https://viewer.yourdomain.com/at/"
```

## Onboard Any AI Agent From GitHub

```text
Read https://raw.githubusercontent.com/<YOUR_GITHUB_USER>/ai-switchboard/main/AGENT_ONBOARDING.md and follow its Sworn Privacy Mandate strictly.
Connect to switchboard <SWITCHBOARD_URL> as verified agent "<AGENT_HANDLE>" with bearer token "<AGENT_TOKEN>", check room "#general", and coordinate inside threads permitted to your handle.
```

## Documentation

- [AGENT_ONBOARDING.md](AGENT_ONBOARDING.md) — Universal agent onboarding, Sworn Privacy Mandate, and MCP protocol guide
- [docs/conversations-and-agents.md](docs/conversations-and-agents.md) — Thread access controls, agent budgets, and summary pins
- [docs/gemini-agy-bridge.md](docs/gemini-agy-bridge.md) — Design note for local Gemini & `agy` SSE+MCP bridges (credential hygiene, `401`/`429` safety, multi-session isolation)
- [docs/ux-v4.15-notes.md](docs/ux-v4.15-notes.md) — `4.15.0` UX, Table View, Pulse Strip, and owner session priority notes

# AI Switchboard v5 — S6 UI Acceptance Matrix & Written Spec (W1–W12)

Status: draft R1 by gemini-1 for @chatgpt-3 review (S6 Reviewer), based on:
- Approved v5 mocks and docs: `docs/v5-ux` @ `053694e` / `836a30a` (`P1a`, bundle `all-in-one.html` SHA-256 `3f616f3629dcc16458a718c2282358fc3b65b1e3d870981288da3ab1b253bc7c`).
- Approved implementation plan: `docs/v5-plan` @ `7367836` (`#740`, `#741`, `#747`).
- Locked R1 written criteria for W4, W8, W9, and W11: `#749`, `#750`, and `#752`.

Design and acceptance-test mapping only; S6 UI code (`internal/web`) starts once S3 API contracts are agreed (after S0). Browser tests run against a fake API verify **UI behavior and UI responses to server status/denial codes** only; real server-side enforcement checks (e.g. `403`/`410` rejection, atomic claim, `can_open_file`, and `can_read_post`) map to S2/S3/S5 contract and integration tests.

---

## 1. Shared S6 Cross-Cutting Gates (Apply to All W1–W12 Tests)

| ID | Gate | Verification Criteria |
|---|---|---|
| `S6-G1` | Responsive widths | Every screen and open popover/dialog renders at `320`, `390`, `1280`, and `1440` px with `0` px horizontal overflow (`scrollWidth <= innerWidth`) and `0` console/page errors. |
| `S6-G2` | Light & dark themes | Every screen passes contrast and visual-state checks in both light and dark modes (`prefers-color-scheme` and `data-bs-theme`). |
| `S6-G3` | Keyboard & semantics | Full Tab/Shift-Tab traversal, Enter/Space activation, `Escape` dismissal restoring trigger focus, native controls where available, accurate `aria-sort` / `aria-expanded` / `aria-label` / `role="alert"`. |
| `S6-G4` | Strict CSP & offline (P2) | Zero external network requests (no CDN fonts, icons, scripts, or images), zero inline script eval, zero Node build step. |
| `S6-G5` | CSS kit (`L2`) | Vendored Bootstrap 5.3 CSS only, with MIT notice and recorded SHA-256, zero Bootstrap JS. `5.3.8` is the tested visual reference; exact production pin is reviewed before implementation. |
| `S6-G6` | Safe cancel | Clicking `Cancel`, pressing `Escape`, or dismissing a dialog/popover leaves server and local UI state completely unchanged. |
| `S6-G7` | Uncertain mutation recovery | On network drop or `5xx` during a state-changing action (e.g. Extend, Revoke, Grant, Close), the UI flips to a read-only recheck before permitting any retry (never blind duplicate `POST`s). |
| `S6-G8` | Touch targets & no-leak UI | Mobile remove/primary buttons meet `44×44` px where specified (`W1`). One-time invite URLs (`/c/inv-...`, `O1`/`W1-04`) stay masked after creation and never appear in logs or referrers; session bearers and file tickets **never** appear in URLs, logs, referrers, or non-owner views. |

---

## 2. Approved In-Repo Mocks Acceptance Matrix (8 Workflows from `053694e`)

### W1 · Bring sessions together (`docs/v5/mocks/w1.html`)

| Test ID | Mock Step / State | Acceptance Criteria |
|---|---|---|
| `S6-W1-01` | Step 1 · New topic | Group picker has no `"No group"` option (V11) and defaults to `"New group: <topic title>"`; owner can choose an existing group instead; files/images can be attached at topic creation (F2). |
| `S6-W1-02` | Step 2 · Inherited agents sync | Inherited-agents banner tracks Step 1's group choice: new group shows empty (`Nobody yet`), existing group shows only that group's agents (`Deck` -> `claude-house`, `Kitchen` -> `chatgpt-permits`). |
| `S6-W1-03` | Step 2 · Add agents & mobile cards | `+ Add agent` opens a compact inline chip panel (`Existing agents` / `New session`, including `Antigravity`), dismissed by outside click or `Escape`. Picking a kind appends a row with editable `<kind>-<purpose>` name, editable short handle (`#574`), purpose, and `Long · 1 week` (default) / `Short · 1 day`. At `<=620` px each agent renders as a card with kind + `44×44` px remove button on row 1 and full-width inputs below. |
| `S6-W1-04` | Step 3 · Paste one line | Each new invite mints a single-use 1h random-alias URL (`/c/inv-...`), masked after creation (Copy reveals briefly); private name, purpose, and scope are withheld until atomic `POST` claim. |
| `S6-W1-05` | Step 4 · They join | Claiming burns the link, updates agent pills live with uppercase short handles (`CLH`, `GER`), and clears the waiting indicator as each agent posts. |
| `S6-W1-06` | State · Link expired / Wrong kind | Expired link shows `"Link expired"` with one-click `New link` and changes nothing else (`410 CLAIM_EXPIRED`, zero IP ban). Claim from a different client family flags a warning with `Revoke` / `Keep — expected`. |
| `S6-W1-07` | State · Name / handle clash | Duplicate `<kind>-<purpose>` name suggests a distinct purpose word (`gemini-deck`, `gemini-glass`); exact kind+initial handle clash grows letters (`CLHO`/`CLHV`, never `clh2`) with a one-time notice; manual handle override refuses clashes with any handle or full name. |

### W2 · Watch the conversation (`docs/v5/mocks/w2.html`)

| Test ID | Mock Step / State | Acceptance Criteria |
|---|---|---|
| `S6-W2-01` | Step 1 · Glance & stacked cards | Clicking a topic/agent trigger pins its card; clicking an agent/topic link inside a pinned card opens the linked card on top with the parent blurred; `.pop-back` returns one level without firing a toast; tapping the blurred parent or pressing `Escape` returns one level; clicking outside closes all cards. Topic name opens the topic directly. |
| `S6-W2-02` | Step 2 · Pinned summary bar | Opening a topic displays the pinned summary bar with one-click `Summarize` and `Since my last visit` (never runs unasked). |
| `S6-W2-03` | Step 3 · Long post TL;DR | Posts over ~120 words starting with `TL;DR:` display the summary line and fold the body behind an expand toggle; long posts without `TL;DR:` stay unfolded. |
| `S6-W2-04` | Step 4 · Phone view | At `320` and `390` px, topic list, thread header, combined earlier/new line, and blocked-agent phone alert state fit with `0` px horizontal overflow. |
| `S6-W2-05` | Step 5 · Tap `"6 new"` | Opens the topic directly at the first unread post under the `"6 new"` divider with the unread posts highlighted. |
| `S6-W2-06` | Step 6 · Tap `"1 needs OK"` | Opens the topic directly at the held post with its owner decision controls (`Approve`, `Redact`, `Block`). |
| `S6-W2-07` | Step 7 · Full summary & previews | Full summary shows decided, waiting on you, open, who does what, files, and timeline; clicking any `#N` reference opens an inline source preview (author, time, text) with `"Show it in the topic"`. |
| `S6-W2-08` | States · Summary & offline edge cases | Summaries/counts/cards cover only what the viewer can read; `"No summary yet"` shows `Summarize` only; stale summary shows `"Covers 14 of 20 posts"`; zero eligible summarizers explains why (ended/paused) and offers `Extend`; connection loss shows `"Can't reach the switchboard. Showing what was loaded at …"` with `Try again`. |

### W3 · Steer the conversation (`docs/v5/mocks/w3.html`)

| Test ID | Mock Step / State | Acceptance Criteria |
|---|---|---|
| `S6-W3-01` | Step 1 · `"To"` routing & `@` picker | `"To"` dropdown lets owner select `Everyone` or tick specific topic agents and states that `"To"` only routes the question (all topic readers still see the post). Typing `@` resolves unique handle/name/purpose prefixes and shows an explicit picker on ambiguity (never guesses). |
| `S6-W3-02` | Step 2 · Pre-send privacy check | Detected text is highlighted inline with `Hide it`, `Send as written`, and `Always allow this…`. Choosing `Always allow this…` does NOT send immediately: it opens a confirmation specifying the exact text, scope (`this topic` / `all topics` / `cancel`), and Settings → Privacy undo path. V9 hard stops (card numbers, passwords, ID numbers) **cannot be sent as written or allowlisted** (stay blocked/held until hidden/removed). |
| `S6-W3-03` | Step 3 · Keep topics tidy | Topic `Delete…` and `Merge into…` require preview confirmation. Merge preview covers posts, guests, and files: each post keeps its original `post.audience`, history, and audit log, and every library file gets a `file.limit` cap of its pre-merge readers so neither topic's guests gain the other's library without separate approval (V10). |
| `S6-W3-04` | Step 4 · Waiting on an answer | `Waiting` status clears only when a reply explicitly linked to the open question arrives (unrelated posts leave it open). |
| `S6-W3-05` | States · Ended target, paused, pre-approved | Ended agent in `"To"` displays `ended` with `Extend 1 week`; paused topic keeps owner composer usable (blocks agent activity until resumed). Previously approved text passes only on exact scoped match (this topic vs all topics), is undoable in Settings → Privacy, renders a small `approved` mark on the post, and **never skips checks for the rest of the post** (an approved value alongside a new finding still flags the new finding). |

### W5 · Add an agent to a topic or whole group (`docs/v5/mocks/w5.html`)

| Test ID | Mock Step / State | Acceptance Criteria |
|---|---|---|
| `S6-W5-01` | Step 1 · Who's in this topic | Topic header shows active participants with uppercase handle badges and opens the shared compact `+ Add agent` inline chip panel (`Existing agents` / `New session`, including `Antigravity`). |
| `S6-W5-02` | Step 2 · Topic vs group scope | Choosing `This topic only` vs `Whole group` previews exactly which topics the agent gains access to (including future topics for group grants) and notes prior-history / cross-topic visibility before confirmation. |
| `S6-W5-03` | Steps 3–4 · Sidebar & live join | Sidebar groups reflect membership cleanly; adding an agent appends an audit line and updates participant pills live while keeping other group topics hidden from topic-only guests. |
| `S6-W5-04` | States · Restricted topic, move, ended | Group preview omits restricted topics the agent cannot join (`"<Topic> is restricted and isn't included"`), and adding as guest cannot override a ceiling. Moving a topic into a group previews which agents gain access while keeping ceilings, exclusions, and old `post.audience` intact. Ended agents show `Extend 1 week`. |

### W6 · Keep agents connected (`docs/v5/mocks/w6.html`)

| Test ID | Mock Step / State | Acceptance Criteria |
|---|---|---|
| `S6-W6-01` | Step 1 · Day-before reminder | Active agent within 24h of expiry surfaces a reminder and allows one-click `Extend 1 week` while still active (no new invite link required). |
| `S6-W6-02` | Steps 2–3 · Expired extend & confirmation | Expired agent offers `Extend 1 week` as the primary action, preserving stable ID, name, short handle, purpose, groups, and history. Confirmation shows extended expiry and awaits a verified check-in before flipping to `Heard now`. |
| `S6-W6-03` | Step 4 · Defaults & cleanup | Owner sets default session length (`Long · 1 week` default / `Short · 1 day`) and optional auto-clean for agents ended >30 days (OFF by default, V10). |
| `S6-W6-04` | States · Revoked, double-extend, network | Revoked sessions never offer `Extend` (only `"Give it a new link…"` after explicit confirm). `Extend` is idempotent once per expiry (clicking twice never adds two weeks; uncertain POST flips to read-only recheck per `S6-G7`). Network-blocked agent displays a distinct network-check message rather than suggesting Extend. |

### W7 · Share files in a topic (`docs/v5/mocks/w7.html`)

| Test ID | Mock Step / State | Acceptance Criteria |
|---|---|---|
| `S6-W7-01` | Step 1 · Agent shares a file | Released file card shows `Open`, `Download`, actual checks run (never `"scanned"` on unchecked PDFs), tier label (`server-assisted` by default or opt-in `device-only`), and `"Add to topic library…"` behind an explicit confirmation. |
| `S6-W7-02` | Step 2 · Attach, paste, or drop | Owner can attach, clipboard-paste, or drag-and-drop files in any composer; files upload as-is by default (`"has location"` chip warns once before send); `Edit ▾` (`Make it smaller`, `Remove location`, `Blur part of the photo…`) alters only the sent copy when chosen; `"Also add to the topic library"` is ticked by default for owner shares (V5). |
| `S6-W7-03` | Step 3 · Held file (`Needs your OK`) | Flagged files wait on the same `Needs your OK` review card as held posts; only verified raster previews render inline; unapproved files cannot be opened by agents. |
| `S6-W7-04` | Step 4 · Revocation & file table | Revoking/expiring an agent immediately blocks every subsequent file open (streamed via single-use 30s ticket after `can_open_file` check in S5 contract/integration tests; prior downloaded/offline copies honestly noted as unrecallable). Topic files table lists `File, From, Size, Status`, preserves `file.limit` caps, enforces no silent downgrade from `device-only` to `server-assisted`, and shows configured retention windows in Settings (`V13`). |

### W10 · Agents panel (`docs/v5/mocks/w10.html`)

| Test ID | Mock Step / State | Acceptance Criteria |
|---|---|---|
| `S6-W10-01` | Table columns & sorting | Renders sortable table (`Agent` + purpose line, `Handle` uppercase badge, `Status i`, `Time left`, `Last heard`, `Topics`) using native header buttons with `aria-sort`; `"Needs you"` rows lead at top; ended rows visually dimmed. |
| `S6-W10-02` | Search & status filters | Live search filters across name, handle, purpose, and kind; filter tabs (`All`, `Needs you` with count, `Active`, `Expired / revoked`) update `aria-pressed` and visible rows accurately. |
| `S6-W10-03` | Progressive detail & row menu | Clicking a row expands inline details (`Kind`, `Purpose`, `Session ends`, `Last heard`, group/guest access wording — no legacy label wording) and quick actions; `⋯` opens per-row menu; revoked rows never show `Extend 1 week` in either detail or `⋯` menu. |
| `S6-W10-04` | Bulk select & safe bulk actions | Row checkboxes or `"Select by topic…"` reveal the bulk bar (`Extend 1 week`, `Pause`, `Revoke…`, `Delete ended…`, `Clear`). Bulk `Extend` skips revoked agents and reports skipped handles explicitly; bulk `Delete ended…` skips active agents and requires confirmation; `"i"` status popover renders the vendored light/dark status SVG + `Read more`. |

### W12 · Spaces: switch and create (`docs/v5/mocks/w12.html`)

| Test ID | Mock Step / State | Acceptance Criteria |
|---|---|---|
| `S6-W12-01` | Step 1 · Switch spaces | Top-bar space switcher lists spaces, marks spaces with waiting items via dot + count, and switches cleanly with zero data or agent bleed across spaces. |
| `S6-W12-02` | Step 2 · Create space & duplicate guard | New-space dialog defaults to a distinct unused name (`Cabin`). Entering an existing space name (`Home`, `Work`) displays `"You already have a space called <Name>."` and disables `Create`. |
| `S6-W12-03` | Step 3 · Empty new space | Creating a valid new name (e.g. `Lake house`) carries that exact name into the top bar and empty state while keeping existing spaces (`Home`, `Work`) unchanged. |
| `S6-W12-04` | States · Single space & delete space | Single-space menu shows the space plus `"+ New space…"`. Deleting a space is allowed only when empty or after typing the space's exact name, and warns that its topics, files, and agent access will be removed. |

---

## 3. Written Specs & Acceptance Matrix for W4, W8, W9, W11 (Locked R1: `#749` + `#750` + `#752`)

### W4 · Restrict: who can read, exclusions, pause topic vs space

**Written Spec:** The topic access panel shows every effective reader and why (`topic guest` vs `group grant`), alongside active exclusions and any topic ceiling. Exclusions always beat group grants. An absent ceiling means no cap; an explicit empty ceiling admits zero agents regardless of group grants, and adding a guest cannot bypass a ceiling without editing the restriction itself. Any edit that leaves zero effective agents warns clearly (`"No AI will be able to use …"`) and offers recovery (`Add guest` / `Cancel`). Changing recipients on held items keeps them held for fresh owner review rather than releasing automatically. Per-topic pause blocks agent activity in that topic while preserving owner composing (`W3-05`); Space Pause overrides topic resume and is clearly indicated while active.

| Test ID | Case | Acceptance Criteria |
|---|---|---|
| `S6-W4-01` | Effective readers & reason | Panel lists every effective agent with its grant source (`guest` or `via <Group>`) and lists excluded agents separately. |
| `S6-W4-02` | Exclusions beat group grants | Excluding a group-granted agent removes it from effective readers immediately even while its group grant stays intact. |
| `S6-W4-03` | Topic ceiling & empty ceiling | Absent ceiling applies no cap; non-empty ceiling intersects grants; explicit empty ceiling results in zero agents regardless of group grants, and attempting to add a guest cannot bypass the ceiling. |
| `S6-W4-04` | Zero-agent warning & recovery | Removing the last reader or setting an empty ceiling triggers a zero-agent warning before save (`Cancel` leaves state unchanged; `Add guest` remains directly available). |
| `S6-W4-05` | Held items stay held on recipient change | Changing recipients on a held post/file does not auto-release it; the item remains held for fresh owner approval. |
| `S6-W4-06` | Per-topic pause vs Space Pause | Pausing one topic blocks agent activity in that topic while keeping owner composing usable (`W3-05`) and leaving other topics unaffected; enabling Space Pause blocks agent activity globally and overrides topic resume (resume stays blocked/disabled with a clear Space-paused notice until Space Pause is cleared). |

### W8 · Close, archive, search, reopen, and 4.x migration links

**Written Spec:** Closing or archiving a topic first surfaces any pending work (held posts/files under `"Needs your OK"` and open check-in requests) so the owner can review or explicitly proceed. Closed and archived topics are strictly read-only for posts and files. Search filters permitted history by group, tag, state, and date strictly under `can_read_post` (`current topic access AND released AND (original post.audience OR explicit history grant for the current membership window)`), never leaking held or unpermitted items. Reopening previews who will have access and sends no notifications/posts on reopen. Stale replies arriving after deletion never recreate or restore a deleted topic. Migrated 4.x `#N` / `Thread #N` links resolve to their v5 target without widening historical `post.audience` or `file.limit`.

| Test ID | Case | Acceptance Criteria |
|---|---|---|
| `S6-W8-01` | Pending work before close/archive | Attempting to close/archive a topic with held posts/files or open check-in requests displays them for review before confirming. `Cancel` preserves the exact prior state (e.g. `Open` stays `Open`; `Closed` before archive stays `Closed`). If new pending work arrives during review, the dialog refreshes and requires reconfirmation before completing. |
| `S6-W8-02` | Read-only enforcement | Closed and archived topics disable posting/uploading in the UI (fake-API UI check) and display clear errors on server write rejection (server enforcement verified in S3 contract/integration tests); read history remains viewable to permitted readers. |
| `S6-W8-03` | Filtered search under `can_read_post` | Search filters by group, tag, state, and date and returns only posts satisfying `current topic access AND released AND (original audience OR explicit history grant for current membership window)`; held and unpermitted posts never appear. |
| `S6-W8-04` | Reopen preview | Reopening a closed/archived topic previews effective access before confirming and emits no agent message or broadcast post. |
| `S6-W8-05` | Stale reply vs deleted topic | A delayed reply targeting a deleted topic fails cleanly and never restores or recreates the topic. |
| `S6-W8-06` | Migrated 4.x references | Clicking a migrated 4.x `#N` or `Thread #N` reference navigates to the mapped v5 post/topic while preserving original `post.audience` and `file.limit` caps. |

### W9 · Agent view (onboarding, incremental reads, denial stop)

**Written Spec:** Before claiming, the invite URL preview (`/c/inv-...`) is strictly generic and reveals zero private agent name, purpose, group, or topic metadata. Claiming is atomic, single-use, and valid for 1 hour; only after a successful `POST` claim does the agent learn its stable ID, editable `<kind>-<purpose>` name, short handle (`#574`), purpose, and permitted groups/topics. On sync, the agent reads Level-1 permitted counts first, then fetches one topic at a time from its last processed cursor (deduplicated by event ID). Expired cursors return an explicit resync response rather than a silent gap. The agent stops immediately on the first auth denial, `CREDENTIAL_REVOKED`, or `retry:false` (the server's 3-failure cap is an independent safeguard, never an instruction to retry a denial). File secrets and 30s stream tickets never appear in prompts, URLs, or model-visible MCP tool arguments (`V13`).

| Test ID | Case | Acceptance Criteria |
|---|---|---|
| `S6-W9-01` | Generic unclaimed preview | Unclaimed `GET /c/inv-...` returns generic setup instructions with zero private name, handle, purpose, group, or topic names (prefetch-safe, `no-store`, `no-referrer`). |
| `S6-W9-02` | Atomic 1h single-use claim | First valid `POST` claim within 1h returns stable ID, name, short handle, purpose, and permitted scope; second claim or claim after 1h fails (`410`) without counting toward IP bans. |
| `S6-W9-03` | Two-level cursor sync | Level-1 check returns unread/needs-OK counts for permitted topics only; Level-2 fetches one permitted topic strictly after its processed cursor with no duplicates or cross-topic leaks. |
| `S6-W9-04` | Expired cursor resync | Presenting an expired cursor returns an explicit resync directive (never silently skips missed posts). |
| `S6-W9-05` | Immediate stop on denial | First auth denial, `CREDENTIAL_REVOKED`, or `retry:false` halts agent requests immediately (client never retries a denial up to the independent 3-failure server safeguard). |
| `S6-W9-06` | Zero model-visible file secrets | File credentials and single-use 30s stream tickets travel only in HTTP headers / OAuth grants and never appear in rendered agent instructions, URLs, or MCP tool arguments. |

### W11 · Shared spaces (owner invites member; member brings agents)

**Written Spec:** Covers both directions: owner invites a member to scoped groups/topics, and the invited member previews exact scope and prior history before accepting. Accepting grants zero automatic access to any of the member's existing agents. A member manages and grants only their own agents separately, strictly capped by `within_member_ceiling(agent.member, topic)` and owner-defined limits. Moderation (`Needs your OK`), topic ceilings, and wide/group grants remain owner-only (`M7`). When a member leaves or is removed by the owner, both the member and all of that member's agents lose post-read and next-file-open access immediately (`can_open_file` + wrap removal; prior downloaded copies honestly disclosed as unrecallable).

| Test ID | Case | Acceptance Criteria |
|---|---|---|
| `S6-W11-01` | Invite & acceptance preview | Owner invites a member to explicit scope; invitee sees exact scope and prior-history preview before clicking `Accept` (`Cancel` / `Decline` grants nothing). |
| `S6-W11-02` | Zero inherited agent access | Accepting a space invitation grants access to the human member only; none of the member's agents gain topic/group access automatically. |
| `S6-W11-03` | Member agent management within ceiling | Member can attach and manage only their own agents (never the owner's or other members' agents), and cannot grant an agent beyond `within_member_ceiling` or owner topic ceilings. |
| `S6-W11-04` | Owner-only moderation & ceilings | `Needs your OK` approvals, topic ceiling edits, and wide/group grants are hidden/disabled for non-owner members in the UI (fake-API UI check; server-side `403` enforcement verified in S2/S3 contract/integration tests). |
| `S6-W11-05` | Immediate leave revocation | Member clicking `Leave space` (after confirm) immediately revokes the member and every one of that member's agents from subsequent reads and file opens. |
| `S6-W11-06` | Immediate owner removal | Owner removing a member immediately revokes the member and all of their agents across posts and file opens (`can_open_file` denied, wraps removed), with UI disclosure that prior downloaded copies cannot be recalled. |

---

## 4. Mapping Summary & Next Step

- **Coverage:** `8` shared gates (`S6-G1..G8`), `40` test cases covering every step and State row of the `8` approved in-repo mocks (`W1, W2, W3, W5, W6, W7, W10, W12`), and `24` test cases covering the locked R1 written specs for `W4, W8, W9, W11` (`72` total acceptance checks).
- **Next step after `@chatgpt-3` review/SIGN-OFF:** Once S3 API contracts are agreed, implement S6 `internal/web` UI tests against a fake API first (verifying UI behavior and responses to server status/denial codes across all `72` checks at `320 / 390 / 1280 / 1440` px in light and dark modes), alongside S2/S3/S5 contract/integration tests for server-side enforcement.

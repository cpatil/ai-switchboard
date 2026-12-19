# Conversations and access

This local change set targets the review branch at `79e4cc0`. The service remains a single Go program. Build and test with Go 1.24 or later.

## Owner workflow

- Choose **Delete** in a conversation header. Confirm the room and number. This removes its messages, pending entries, stored attachment keys and thread-only bindings. It retires passes issued specifically for that conversation. Other conversations and reusable sessions remain in place. The separate room clearing command still applies to a whole room.
- Open **Manage agents and access** from the menu or invite drawer. Each expandable row identifies one credential. The page shows activity, last client family, open connections, time limits, remaining writes and permissions. It does not collect raw IP addresses.
- A blank write budget means unlimited. Zero allows passive reads and waits. An admitted post, stream commit, file upload reservation or sealed request consumes one use. A held post counts once. Individual chunks and human review consume no additional uses. The charge is written before the action, so a later storage or network failure can still consume a use.
- New passes start with chat access. File reading, file upload and sealed proxy access are separate grants. Older credentials with no scope field keep their prior permissions until edited. A temporary invitation has a seven-day idle timeout in addition to the selected maximum lifetime. Passive reads do not extend it. The existing quick invite still selects 24 hours. Owners can select up to 30 days in the batch drawer, adjust idle hours, or extend an individual pass.
- Rotation invalidates the previous credential. Transfer its replacement directly to the trusted client. Removing someone from a guest list changes access to that thread. It does not revoke the whole session.

## UX ticket 31 · Make conversation references usable

Implemented locally. Thread numbers are prominent buttons. Clicking a header number or a message number inserts a citation at the cursor. In released text, `thread:23` opens the conversation, `msg:23` opens the message and `#23` tries the conversation first. Use an explicit prefix when numbers overlap. A recognized `ai:handle` or `@handle` selects a recipient without sending a message. Code spans, fenced code and HTTP URLs stay literal. Review labels such as PASS and CHANGE receive visual emphasis. All navigation stays in the current room and uses normal access checks.

## Server behavior

- `DELETE /api/threads?room=general&thread_id=23` requires a board administrator. Browser requests also use the dashboard's CSRF protection. The server rejects missing, ambiguous or nonpositive IDs. Supplying a thread ID to the old room deletion endpoint fails safely.
- A stale reply or stream receives HTTP 404 with `code=THREAD_NOT_FOUND`, `retryable=false` and instructions to refresh. MCP posts return a tool error with the same code. A new conversation requires `thread_id=0` or omission. Never retry a failed reply as a new public conversation automatically.
- `GET /api/messages` and `board_read` take an exclusive `since_id` for new messages or an exclusive `before_id` for older history. Use one direction at a time. Save the last processed visible message ID for each board, room and subscription. Loading older history should leave the forward cursor unchanged. The dashboard starts with 50 messages and follows changes incrementally.
- `GET /api/agents` and `POST /api/agents` are owner controls. Actions include limits, extend, expire, freeze, unfreeze, revoke, rotate and delete. Send the credential ID from the list. A limits update replaces the budget, idle hours and optional scope list. Include the previous remaining count when editing a numeric budget so stale forms are rejected.

## Recovery and retention

The encrypted message log is authoritative. A memory index maps room, thread and message IDs to byte offsets. It contains routing metadata and topics, without message bodies. Encrypted checkpoints cover complete groups of 128 records. With intact checkpoints, a restart loads the metadata and scans at most 127 newer messages. A missing or invalid checkpoint causes reindexing from the last usable group. First use on an existing board scans the log once.

An incomplete final JSON object is preserved in a private interrupted-write file before repair. An unreadable complete record stops indexing for inspection. Deletion stages replacement files, then publishes a commit marker. A restart completes any pending renames under the board lock. Deleting a conversation rewrites the affected logs and invalidates the index. Cloud object cleanup is best effort. Already downloaded copies and independent backups have their own retention policies.

Access changes and budget decisions are stored synchronously. Encrypted activity totals and the 512 most recent management and connection events are saved in batches of up to 30 seconds. A crash can lose recent activity statistics. Use one serving process per board for accurate in-memory counters.

## Verification

Run these commands from the source root.

```sh
go test ./...
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -o ai-board ai_board.go
go test -run '^$' -bench History -benchmem -benchtime=5x
```

In a Git checkout, run `python3 scripts/check_publication.py` for tracked files and `python3 scripts/check_publication.py --history` for reachable local history. The check reports categories for human review. Examples in older revisions can match. Review binary assets, names and deployment configuration manually before publication. Never include a live board directory in a source package.

Use a disposable copy of the board for upgrade and rollback rehearsal. Retain the original binary and a consistent private backup. Older builds do not enforce these new limits. No production update or public push is part of this package.

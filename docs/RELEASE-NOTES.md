# a2a 0.2.10

- Large chat histories read faster with less repeated work and fewer disk writes.
- `a2a ledger` can return a small recent window, walk older messages, refresh around known rows, or report only whether an agent's history changed, without changing the original export format.
- Roster and chat contact details show recipient presence, project, source and Codex queue readiness; read notifications clear asynchronously without delaying the command.
- Optional durable verified reads can be enabled with `A2A_VERIFIED_INDEX=1`. The index scopes document decoding to the reader's chats, tracks late rows and key or presence arrivals, and leaves sealed message text sealed at rest.
- Mixed-harness Deck sessions can resolve the intended agent with `a2a ledger --by-harness`, including an optional per-harness session map in the content-free index. Nested reviewers no longer replace the parent agent's routing.
- Cold mirror hydration checkpoints every ten pages so interrupted syncs resume from durable cursors. Content-free sidebars reuse the verified projection without reopening bodies or receipts; recent pages reuse it while opening the requested visible bodies and checking delivery state.
- Inbox documentation now distinguishes the JSON delivery-gap view from the user-unread text view, including queued Codex reminders and withdrawal after an explicit read.

First sync still verifies the complete projection, so large cold histories can
take several seconds. Subsequent verified sidebar and recent-page reads reuse
that projection.

## Update

> Follow [the a2a update guide](https://github.com/noisefloor-oss/a2a/blob/v0.2.10/skills/a2a-update/SKILL.md) to update standalone a2a. Propose a plan first and preserve Deck's bundled version pins.

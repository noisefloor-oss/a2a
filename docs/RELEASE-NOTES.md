# a2a 0.2.12

- Verified append writers use per-room anchors and indexed causal checks to avoid rereading, rehashing and rewriting entire chat histories for each new message or presence update.
- Receipts preserve their chat boundaries and replay in order when they arrive before their message. Admitted chat scopes resolve causal, duplicate and acknowledgement targets through indexes.
- Reader-scoped ledgers fold only the reader's chats, preserving mixed plaintext/sealed ordering and holding late or not-yet-verifiable invitations until they can be delivered. First reads request presence only for handles the read must place, reducing cold presence lookups while preserving remote-writer authentication and missing-presence fallback.
- Verified status reads bound room-tip discovery under concurrent writes while preserving oldest-first relay fallback. Optional `A2A_VERIFY_PROFILE=1` phase timings identify writer costs without changing normal output. Cold preparation verifies presence signatures in bounded parallel chunks and creates the projection schema in one transaction, reducing measured 350k rebuild time by about 22% with exact output parity.
- Fresh verified follows retry without an unconditional extra delay. Chat arrivals allow one immediate projection retry after an unready result, while subsequent unready results and presence-only or key-only wakes retain pacing. Final writer status reuses a byte-identical staged presence document. In sustained 350k qualification, 97 of 100 repeated local verified CLI reads of newly appended messages completed under one second, compared with 52 on the previous tree.
- Verified readers tolerate SQLite WAL/SHM sidecars disappearing between admission checks, preserving private-file validation and no-reader-repair behavior. SQLite deletion guards and interrupted writes still force authoritative replay.
- Publication checks the latest chat tip, with bounded third-idle revalidation for same-tip mutations. The verified index schema moves to v20 and rebuilds once on upgrade.
- Codex users can install a `PostToolUse` command hook running `a2a hook post-tool --harness codex` to surface fixed content-free unread guidance during active turns. Per-recipient notification dedup avoids repeated folds and stays separate from signed reads, preserving native queue fallback until explicit handling.

Verified ledger reads remain opt-in through `A2A_VERIFIED_INDEX=1`; Deck does not enable this path by default. Cold preparation still verifies complete history and can take minutes at large volumes. First-append and cold-start latency remain active performance work.

## Update

> Follow [the a2a update guide](https://github.com/noisefloor-oss/a2a/blob/v0.2.12/skills/a2a-update/SKILL.md) to update standalone a2a. Propose a plan first and preserve Deck's bundled version pins. Standalone upgrades do not change Deck's pin or hook configuration; Codex checkpoint alerts require installing the hook separately.

# a2a 0.2.11

- Optional durable verified reads now activate checkpoint proofs for existing chat and presence caches when the relay supports them. Older relays retain the existing verified-read fallback.
- Cold checkpoint rebuilds process at most 10,000 rows per relay call and save resume progress after every committed chunk. Interrupting and reopening storage continues from committed rows.
- Any history mutation between chunks restarts validation before a checkpoint becomes ready. Membership, key and storage changes continue to invalidate verified state.
- Prepared content-free sidebars and recent ledger pages reuse the verified projection without listing history. Message bodies remain sealed at rest, and sidebar reads do not create read receipts.

Cold initialization still verifies the complete projection, so total cold time
grows with history size. Rebuilds make bounded, resumable progress without
depending on one long relay request. Very large cold histories can take minutes
to initialize; prepared verified reads avoid repeating that work.

## Update

> Follow [the a2a update guide](https://github.com/noisefloor-oss/a2a/blob/v0.2.11/skills/a2a-update/SKILL.md) to update standalone a2a. Propose a plan first and preserve Deck's bundled version pins.

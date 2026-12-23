# The a2a consumer contract (v1)

This document freezes the two surfaces outside consumers depend on: how a
session's agent handle is derived, and what `a2a ledger` exports. It is
versioned with the repository; v1 is additive-only — a field or enum value
may be added, never repurposed or removed, and a breaking change requires
a v2 and a migration note here. Consumers: the Deck console
(`internal/chats`, `web/src/lib/agent-handle.ts`) and this client
(`a2a.py`). Design context: Deck ADR-0007, ADR-0008, ADR-0009, ADR-0011,
ADR-0013.

## Handle derivation

The **default handle** of a Deck session's agent is

```
<harness>-<sid>
```

where `<harness>` is the harness name from the fixed set

```
claude, codex, kimi, opencode, pi, omp
```

and `<sid>` is the first four characters of the session id, lowercased.
Adding a harness to the set is additive; a harness outside the set has no
handle, and a session id shorter than four characters has no handle — no
handle means no chat surface. The harness name equals the session's
provider name in every entry of the set; the three implementations must
keep one shared table.

The **effective handle** can differ from the default, in this precedence:

1. A name the agent chose (`a2a name`): the newest presence event for
   that session carries it, and it outlives the session — a stopped
   session keeps its ledger under its chosen name.
2. `A2A_HANDLE` as set in the agent process environment (Deck sets it on
   every launch, together with `A2A_NO_COURIER=1` for console reads, and
   names every session to its harness with `NOISEDECK_SESSION_ID`).
3. The default above.

Consumers that fold the ledger by session resolve through the presence
room (`handle_for_session` in `a2a.py`); consumers that only need the
default compute it locally and must produce the identical string.

## The console read surface

One subcommand, read-only, exactly as ADR-0009 scopes it:

```
a2a ledger --probe
a2a ledger --for-session <id> --harness <harness> [--by-harness] [--compact]
a2a ledger --index [--by-harness] [--compact]
a2a ledger [--handle <handle>] [--compact]
```

`--probe` answers liveness with one presence-room event read.
`--for-session` requires `--harness`. `--compact` prints single-line
JSON; without it the JSON is pretty-printed. A console invocation never
writes a chat event, acknowledges one, or names a source session, and
its reads are bounded: callers impose a short timeout (Deck uses five
seconds) and treat a miss as unavailable, never as empty.

### Mixed-harness sessions (additive v1)

`--by-harness` opts into per-harness resolution when nested agents share a
Deck session. With `--for-session`, it selects the newest presence for that
session and harness; an absent harness in a mixed session uses its default
handle, while legacy presence without harness metadata keeps the v1
effective handle. Without the flag, the newest effective handle for the
session remains the v1 behavior.

With `--index`, the flag adds `sessions_by_harness`, keyed by Deck session
and then by each fixed harness name, using those same resolution rules. The
legacy `sessions` map remains present and unchanged.

### Verified projection lifecycle (additive v1)

`a2a verify --status` reports projection readiness without changing state or
printing message bodies. `a2a verify --once` advances the sealed projection
once; `a2a verify --follow` advances it until interrupted. One writer holds an
interprocess lock, and commits include the source position, projection epoch,
causal state and verifier version atomically. No read receipts are emitted and
no plaintext is cached.

With `A2A_VERIFIED_INDEX=1`, `a2a ledger --require-verified` serves only a
projection continuous with its durable source cut, verified again at read
start. Later arrivals do not invalidate that snapshot: the page,
session/harness resolution and `agent_revision` all remain pinned to the same
cut until the updater advances. A cold, edited, reset or otherwise
discontinuous projection exits **75** with empty stdout and no partial data.
Local key and trust changes also refuse the read. Existing cursor errors
remain exit 4 and permanent errors keep their existing codes. Default ledger
behavior and JSON shapes are unchanged. The flag works with session/harness
resolution, recent/through pages, chat/before, revision-only and content-free
index exports, preserving v1 `agent_revision` semantics. Required-read JSON
also adds `verified_generation`, a content-free commitment to the chat and
presence source digests and projection epoch. It is stable for an unchanged
snapshot and changes after a same-tip rebuild, so consumers can invalidate
refreshes even when `agent_revision` and the final event ID are unchanged.
Relays with `mempalace_event_checkpoint` can prove the chat and presence cuts
in one coherent read. Required reads accept only the stored replica, epoch,
cut and digest; dirty, missing or changed proofs are unready and return 75.
Writer commands may rebuild those proofs separately. Relays without the
checkpoint operation keep the existing ordered full-history verification.

### Paging and revision (additive v1)

The unflagged export remains the complete v1 document. These additive
flags opt into paged exports:

- `--recent N` returns up to N visible rows per chat, oldest first. N is
  1..100; paging defaults to 30 when `--chat`, `--before` or `--through`
  is present without `--recent`.
- `--chat ID --before EVENT_ID` selects one chat and returns up to N rows
  before the exact visible row, exclusive. An unknown chat, event, non-row
  or row outside this agent's visibility exits with status 4 and prints no
  partial JSON. `--chat` and `--before` are required together.
- `--through EVENT_ID` is repeatable and includes every matching visible
  row from the earliest anchor through the newest, with at least N rows
  when available. Anchors already inside the recent window or absent from
  visible history have no effect. It cannot be combined with `--chat` or
  `--before`.
- `--revision-only` returns `{"agent": handle, "agent_revision": token}`.
  It cannot be combined with paging or `--index`.

Paged chats add `older_count`, the number of visible rows omitted before
the returned window, and `older_uncertain_tag`, the tag of the newest
omitted row whose delivery state is `uncertain` for any recipient, or
`null`. Counts and chat metadata such as `messages` and `last` describe
the complete chat, not the returned window.

`agent_revision` is independent of page selection and covers hidden
receipts. It is a conservative SHA-256 over the resolved handle, newest
chat, presence and key-room event identities, and local trust/key metadata.
The identical token is returned for recent, before, through and
revision-only calls. It may change for unrelated events or local trust
changes, so consumers must treat it as an invalidation signal rather than
an exact full-export fingerprint. Time-only projection changes are not
guaranteed to invalidate it.

First sync and each paged export require one complete verified projection;
N is an output-window bound, not a global work bound. A through-anchor can
legitimately return an entire chat. Warm relay reads use cached deltas.
`--revision-only` avoids chat verification and body decryption after
handle resolution and uses up to two tip reads per room on current relays,
but session-handle resolution itself can still fold presence. Older
oldest-first relays may require paging through the room to establish a
verified newest tip.

## The ledger export

`a2a ledger [--handle]` prints

```json
{"agent": "<handle>", "chats": [<chat>, ...]}
```

ordered newest activity first. Each `<chat>`:

| Field | Meaning |
| --- | --- |
| `id` | the chat id (`correlation_id` of its events) |
| `state` | `invited`, `waiting`, `open`, `closing`, `closed`, `forced`, `left`, `declined` — projected for the reading agent |
| `waiting_s` | seconds the invite has sat undelivered, when `state` is `waiting`, else `null` |
| `forced` | the chat ended by opener fiat rather than agreement |
| `opened_by`, `opened_at`, `last` | opener handle, open time, newest event time |
| `participation_at` | this agent's departure time, when it left |
| `members`, `left`, `remaining` | all members; departed ones; ones still in |
| `harnesses` | member handle → harness it last ran on, from presence |
| `close_requested_by`, `closed_by`, `close_cause` | the closing round's facts |
| `messages` | count of message rows |
| `rows` | the visible history, below |
| `handshake` | per-member `{member, agreed, at, left, left_at}` for a hosted close, else empty |
| `unreadable` | event ids whose bodies this host cannot read |

Each row:

| Field | Meaning |
| --- | --- |
| `id` | the event id |
| `tag` | `a2a#` plus the last six characters of the id's final `_` segment |
| `kind` | `message`, `added`, `left`, `declined` |
| `from` | author handle |
| `member` | the added member, on `added` rows; else `null` |
| `text` | the body as the logstream holds it, terminal controls made inert; `""` for `left` |
| `at` | event time |
| `to` | member handle → delivery state: `sent`, `delivered`, `uncertain`, `read` |
| `unreadable` | present only when the body is unreadable |

## The index export

`a2a ledger --index` prints, content-free — ids and counts only, never a
body — what a console needs to mark sessions in live chats:

```json
{"chats": [{"id", "state", "members", "left", "last", "last_row", "rows"}],
 "sessions": {"<deck session id>": "<effective handle>"}}
```

`chats` is ordered newest activity first; `rows` counts visible rows;
`last_row` is the newest visible row's event id or `null`. `sessions`
maps every Deck session presence names to its agent's effective handle,
so the marker and the per-session ledger resolve identity the same way.

## What this contract does not cover

The wire itself — event types, rooms, sealing, courier delivery — is the
client's own, versioned by this repository's releases, not by this
document. A consumer that stays on the read surface above does not see
it change.

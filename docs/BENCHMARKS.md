# a2a performance benchmarks

`bench.py` is the standing suite for the client's read paths and its
relay-facing behavior. It exists because every performance fix in the
client's history was found reactively, in production:

- Deck PR #1254: a cold `inbox --peek` folded ~20 s against a relay whose
  presence room had grown past 17,000 events; the 5-second subprocess
  budget killed it, the output was parsed as empty, and **no mail was
  delivered** while the roster showed the agent alive and idle.
- Deck PR #1257: one `inbox --peek` issued 95 list calls (17.3 s) because
  reads re-paged whole rooms and bypassed both caches; reads are now
  incremental, so cost no longer grows with the palace.
- Deck PR #1170: a presence pass that takes longer than the host cache's
  validity (3.3 s over 13,800 events against a 2-second cache) left every
  reader repeating the whole pass.
- Deck PR #1193: the courier's own heartbeat (~288 `courier.scan` writes
  per host-day) was the largest single contributor to that presence-room
  growth.
- The 2026-09-29 MemPalace upgrade evaluation measured by hand, on a
  38,959-drawer snapshot, that a search behind a slow read costs 1435 ms
  on MemPalace 3.8.0 versus 574 ms on 3.10.0, and that listing order
  semantics changed between the two.

## What runs

| Scenario | What it pins |
| --- | --- |
| `presence-cold@N`, `ledger-cold@N`, `index@N` (N = 1k, 5k, 20k) | cold read cost at palace scales past today's ~17k-event rooms |
| `verified-many-rooms@100` | require-verified recent-page reads across 100 visible rooms, asserting 1,000 bounded rows from 3,000 bodies, output bytes and bounded relay work |
| `index-by-harness@N` | cold content-free export with per-harness handles for N distinct sessions; missing-harness fallback must stay linear at scale |
| `presence-warm@N` | the incremental reread: a second read must issue a handful of pages, not the room again (PR #1257's class) |
| `observations-cold@4000` | with relay listing, verification and body opening stubbed, cold first-observation admission stays bounded and persists through one merge, not thousands of whole-map rewrites |
| `presence-cold@[3.8-refuses-order]` | a relay that rejects `order=asc` (MemPalace 3.8.0's shape) still reads within budget via the fallback |
| `presence-cold@[3.10-ignores-order]` | a relay that accepts `order=asc` and lists newest-first anyway is **refused loudly**, never folded |
| `courier-idle-scan` | an idle courier scan writes at most one heartbeat (PR #1193's class) |
| `budget-refusal` | a stalled read **raises**; it never resolves to an empty ledger (PR #1254's class) |

Two metrics: wall time and the number of list pages a read issues. Page
count is deterministic — budgets for it are tight. Time budgets carry
headroom (a breach means an order-of-magnitude regression, not scheduler
noise) and were set from measured baselines:

| Scenario | Measured baseline | Budget |
| --- | --- | --- |
| `presence-cold@1000` / `@5000` / `@20000` | 0.008 s / 0.08 s / 0.56 s | 4 / 12 / 45 s |
| `ledger-cold@1000` | 0.133 s | 4 s |
| `index@1000` | 0.039 s | 4 s |
| `index-by-harness@1000` / `@5000` / `@20000` | 0.070 s / 0.370 s / 2.439 s | 4 / 12 / 45 s |
| `verified-many-rooms@100` | 0.653 s, 1,000 bounded rows / 0 history pages | 4 s / 60 pages |

(Presence baselines are from the suite's first full CI run — the self-hosted
Linux ARM64 runner, run 40255515074, 2026-10-26, all 16 scenarios passing.
The ledger and index baselines come from a full local run with 25 exported
member chats at N = 1000 after the fixture correction; the previous figures
measured empty folds. `--json` emits each run's own measurements for every
scheduled run.)

## Running

```sh
python3 bench.py --quick   # smoke sizes, seconds
python3 bench.py           # full suite; exit 1 on any breach
python3 bench.py --json    # machine-readable results
```

CI runs the full suite on a schedule (`schedule` + `workflow_dispatch`
in `.github/workflows/benchmarks.yaml`), not per pull request — timing
assertions belong on a quiet runner, and the deterministic page-count
assertions run in the normal test suite's territory.

## The cost gate: what one read pays on a sealed palace

`bench.py` seeds plaintext events and never opens a box, so not one of the
incidents above — all of them in opening sealed bodies and re-listing
rooms — would fail its budgets. `cost_gate.py` closes that gap. It seeds a
palace of real sealed boxes and runs each hot command in a fresh process,
the way Deck's chat panel invokes the CLI, counting what the command pays.
The counts are deterministic, so their budgets are exact and hold on a
shared runner as on a quiet one.

| Column | What it counts |
| --- | --- |
| `calls` | relay round trips |
| `opened` | sealed bodies opened |
| `parsed` | bytes of relay listing JSON parsed |
| `writes` | state files created or rewritten |
| `cpu` | the command's own CPU seconds, the fixture relay's excluded |
| `wall` | seconds — a backstop only |

### The fixture

A palace is 1k, 5k or 25k sealed chat events under one host's key. The
reader has 30 rooms written by one other agent — an invitation and two
messages each, 90 events, all unread — spread through the palace; every
other room is between two of 97 agents, 20 events to a room. All growth
from one size to the next is history the reader has no part in. The first
room is written by `_send` itself, the tail of `a2a chat` and `a2a reply`,
and the second by the fixture; the gate stops unless the two have one
shape, so the fixture cannot drift from the send path unnoticed. A served
wait advances the client's clock by its slice, so a loop's cache expiries
fall where they do in production whatever the runner's speed.

Each command runs **cold** — a fresh host's first read, over a state
directory holding only what bootstrap makes — and **warm**, over the disk
of a host that is up: `who` and `--index` have run once, as every Deck
host's panel has run them. (For the verified reads a verified `--index`
has built the index.) Every run's output is checked — the reader's ledger
holds exactly its 30 rooms, the index lists every room of the palace with
every box folded, the inbox delivers all 90 rows — so a fold that rejects
rooms or comes back empty can never read as a cheap one.

### What a read pays at 25k sealed events

Measured on one workstation since the fold was scoped to one handle
(task 92) and presence to the handles a read must place (task 93). Each
cell is calls / opened / MB parsed / writes / CPU seconds.

| Command | Cold | Warm |
| --- | --- | --- |
| `ledger --index --compact` | 52 / 24,990 / 25.2 / 1,279 / 6.5 | 2 / 24,990 / 0.0 / 0 / 4.6 |
| `ledger --for-session … --compact` | 52 / 90 / 25.2 / 37 / 2.0 | 2 / 90 / 0.0 / 3 / 0.6 |
| `ledger --compact` | 53 / 90 / 25.2 / 36 / 1.9 | 2 / 90 / 0.0 / 3 / 0.6 |
| `status` | 50 / 90 / 25.2 / 32 / 1.5 | 2 / 90 / 0.0 / 0 / 0.4 |
| `inbox --peek --json` | 52 / 180 / 25.2 / 35 / 2.1 | 4 / 180 / 0.0 / 3 / 1.0 |
| `ledger --probe` | 1 / 0 / 0.0 / 0 / 0.01 | 1 / 0 / 0.0 / 0 / 0.01 |
| `who` | 4 / 0 / 0.1 / 6 / 0.11 | 3 / 0 / 0.0 / 0 / 0.05 |
| `inbox --follow --json`, 25 slices | — | 61 / 540 / 0.03 / 0 / 2.5 |
| `ledger --index --compact`, verified | 57 / 24,990 / 25.2 / 1,280 / 11.8 | 6 / 0 / 0.0 / 0 / 1.0 |
| `ledger --for-session … --compact`, verified | 57 / 24,990 / 25.2 / 1,283 / 12.0 | 6 / 90 / 0.0 / 4 / 0.5 |

From 1k to 25k, with the reader's 90 events held constant:

- **A read made for one handle opens the chats that name it alone.**
  Ninety bodies at every size, cold or warm, where the whole-room fold
  opened 990 at 1k and 24,990 at 25k. The inbox opens each delivered row a
  second time to print it: 180. The follower folds once per idle minute:
  540 opens over its two, where it opened 75,240. And a read writes a
  chat-host record only for its own chats: 37 files, where it wrote 1,282.
- **What still grows for a reader is the room it lists.** A fresh host
  fetches the whole room once, 25.2 MB at 25k, in pages: a cold read's
  relay calls are those pages and a constant. Even warm, every read parses
  the room's mirror, so its CPU grows with history: 0.05 s at 1k, 0.7 s
  at 25k.
- **A cold read asks the relay for presence only where it must.** A box
  this host sealed places its own writer, so the fold looks up placement
  only for writers another host's key sealed, and a ledger asks for the
  harnesses of its own chats' members alone. A fresh host's first `status`
  is 2 calls at 1k and 50 at 25k, the pages exactly; `inbox --peek` 4 and
  52; `ledger` 5 and 53. Before, each made one presence listing per handle
  named in the chat room: 95 → 150.
- **The host-wide `--index` opens every body on the host, warm or cold.**
  It lists every chat on the host, so no one handle's scope can bound it;
  on the default fold it is 24,990 opens and 4.2 s of CPU at 25k.
- **The verified path is flat in relay work for a host that opts in, but
  not in CPU.** The first verified read builds the index by opening
  everything once (57 calls, 17 s at 25k); after that `--index` is 6 calls
  and 0 opens at every size — and still parses the room's mirror and builds
  a row per event (0.04 s at 1k, 1.0 s at 25k; task 94). Deck's handler
  does not set `A2A_VERIFIED_INDEX`, so no Deck host gets this path today.
- Against Deck's 10 s `ledgerReadTimeout`, a cold `ledger --for-session`
  at 25k takes about 4 s here (8.0 s before the fold was scoped). The cold
  verified read is 15 to 17 s. On the same curve twice the history does
  not answer in time.

### Budget policy

Two kinds of assertion, and the difference between them is the policy:

- **Counted budgets, enforced.** `COUNT_BUDGETS` in `cost_gate.py` holds
  what main pays at 1k and at 25k for every row, exactly. Any worsening —
  one more relay call, one more body opened, one more file written — fails
  the pull request until the budget is moved, in the open, in the same
  change. `--quick` enforces the 1k end in under half a minute; CI enforces
  both ends.
- **Scale rows.** The law is that a reader's cost for a fixed 90 events of
  its own does not grow with unrelated history: the largest palace over
  the smallest must stay under 1.5×. `SCALE_ENFORCED` names, per read, the
  columns that keep the law, and only those fail the gate. A read made for
  one handle is enforced warm in every counted column and cold in the
  bodies it opens and the files it writes; `who`, `--probe` and the warm
  verified reads are enforced outright. What still grows is printed as
  `REPORTED` with its ratio, so it is in every CI log, and the counted
  budgets stop it growing worse: the host-wide `--index`, a cold read's
  relay calls and bytes, and CPU, which is never enforced because it is a
  timing measure.
- **Backstops.** Wall at the largest palace, and the follower's CPU per
  idle minute, at about four times what main pays: for a runner that is
  slow, not a fold that changed. A breach with every counted cost in
  budget is a signal to look at the runner.

### Running

```sh
python3 -B cost_gate.py --quick          # 1k alone, enforcing its budgets
python3 -B cost_gate.py                  # 1k, 5k and 25k: what CI runs
python3 -B cost_gate.py --measure --json # every count, nothing enforced
```

`--measure` is how budgets are reset from a new fold: run it, copy its
numbers into `COUNT_BUDGETS`, and say in the pull request why they moved.
CI runs the full gate on every push and pull request (`cost-gate` in
`.github/workflows/ci.yaml`).

## The MemPalace version axis in a lab

The suite emulates the two relay behaviors that differed across
MemPalace 3.8.0 and 3.10.0 (listing-order support). Measuring a real
palace version pair is a lab exercise: point `A2A_MCP_URL` at each
version's relay over the same seeded snapshot, run `bench.py --json`,
and compare. The upgrade evaluation's hand measurements are the
template; this suite makes the client-side half repeatable.

#!/usr/bin/env python3
"""Per-pull-request cost gate: what one command may pay on a sealed palace.

`bench.py` seeds plaintext events and never opens a box, so every read
regression that made `who`, `status` and `inbox` slow in production passed
its budgets: the cost was in opening sealed bodies and re-listing rooms,
neither of which a plaintext fold does. This module closes that gap. It
seeds a palace of real sealed boxes — most of them between agents the
reader has never spoken to — runs each hot command in a fresh process the
way Deck invokes it, and budgets what that command pays.

Four of the six metrics are counted, not timed, so a budget holds on a
loaded shared runner exactly as on a quiet one, and can be tight enough to
pin the scaling law and not only the constant:

  calls     relay round trips (every `_rpc`)
  opened    sealed bodies opened (`open_inner`)
  parsed    bytes of relay listing JSON the command parsed
  writes    state files the command created or rewrote
  cpu       seconds of the command's own CPU, the fake relay's excluded
  wall      seconds — a backstop only, with headroom for runner noise

Each command runs cold (a state directory holding only what bootstrap
makes: a fresh host's first read) and warm (over the disk of a host that
is up — bootstrap, then `who` and `--index` once, as every Deck host's
panel has run them), because a host's first read and its next ones pay
differently.

The law this gate exists to enforce is the `scale` rows: a reader's cost
for a FIXED amount of its own traffic must not grow with unrelated
history. Each command runs at three palace sizes with the reader's own
90 events held constant, and the ratio between the largest and smallest
is measured against SCALE_BUDGET. A read made for one handle folds only
the chats that name it, so its rows sit near 1; the host-wide `--index`
opens every body on the host and sits near 25. SCALE_ENFORCED and
docs/BENCHMARKS.md carry the policy for that.

Run: python3 cost_gate.py [--quick] [--json] [--measure]. Exit is nonzero
when any enforced budget is breached. `--quick` runs the smallest palace
alone, enforcing its end of the budgets; `--measure` reports every count
and enforces nothing, which is how the budgets are set from a new fold.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path
from typing import NamedTuple
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import a2a  # noqa: E402

# Palace sizes in sealed chat events. The reader's own traffic is fixed at
# 30 rooms x 3 events = 90 whatever the size, so all growth is unrelated.
SIZES = (1_000, 5_000, 25_000)
QUICK_SIZE = 1_000
READER = "bob"
WRITER = "alice"
READER_ROOMS = 30
READER_ROWS = 3  # an invitation and two messages, all unread
ROOM_EVENTS = 20
AGENTS = 97
SESSION = "74300000-1111-4222-8333-000000000001"
PROJECT = ("fixture-project", "Fixture project")
# The follower's slices: its opening fold, then IDLE_MINUTE quiet slices
# (a 5-second slice each) twice over, so a periodic fold falls due twice.
IDLE_MINUTE = a2a.IDLE_REFOLD_SLICES
FOLLOW_WAKES = 1 + 2 * IDLE_MINUTE


class Command(NamedTuple):
    handle: str
    argv: list[str]
    check: object  # (output, facts) -> "" or the problem with the output
    env: dict = {}  # what the harness sets beside the command
    runs: tuple[str, ...] = ("cold", "warm")
    after: tuple[str, ...] = ()  # commands that must have run on the host before a warm run


def _reader_ledger(out: str, facts: dict) -> str:
    """The reader's ledger names bob and holds exactly its own rooms."""
    doc = json.loads(out)
    if doc["agent"] != READER:
        return f"resolved agent {doc['agent']!r}, not {READER}"
    rooms = {chat["id"]: chat for chat in doc["chats"]}
    if set(rooms) != set(facts["reader_rooms"]):
        return f"{len(rooms)} chats, not the reader's {READER_ROOMS}"
    if any(len(chat["rows"]) != READER_ROWS for chat in rooms.values()):
        return "a reader's room does not hold its invitation and two messages"
    return ""


def _index(out: str, facts: dict) -> str:
    """The sidebar lists the whole palace, every box folded, content-free,
    and maps the reader's session to the reader."""
    doc = json.loads(out)
    chats = doc["chats"]
    if len(chats) != facts["rooms"]:
        return f"{len(chats)} chats in the index, not the palace's {facts['rooms']}: the fold rejected rooms"
    if sum(chat["rows"] for chat in chats) != facts["sealed"]:
        return f"{sum(chat['rows'] for chat in chats)} rows folded, not the palace's {facts['sealed']} boxes"
    if not set(facts["reader_rooms"]) <= {chat["id"] for chat in chats}:
        return "the index does not list the reader's rooms"
    if any("text" in chat or not isinstance(chat["rows"], int) for chat in chats):
        return "the content-free index carries content"
    if doc["sessions"].get(SESSION) != READER:
        return f"the index maps the reader's session to {doc['sessions'].get(SESSION)!r}"
    return ""


def _unread(out: str, facts: dict) -> str:
    """The inbox delivers the reader's unread mail: every row of every room."""
    rows = json.loads(out)
    by_room: dict[str, list] = {}
    for row in rows:
        by_room.setdefault(row.get("correlation_id"), []).append(row)
    if set(by_room) != set(facts["reader_rooms"]) or any(len(rows) != READER_ROWS for rows in by_room.values()):
        return f"{len(rows)} rows across {len(by_room)} rooms, not the reader's {READER_ROOMS} rooms of {READER_ROWS}"
    if any(row.get("unreadable") or not row.get("body") for row in rows):
        return "an unread row did not open"
    return ""


def _status(out: str, facts: dict) -> str:
    """The reader's status lists its rooms, each with alice."""
    listed = sum(f"Chat: {cid}" in out for cid in facts["reader_rooms"])
    return "" if listed == READER_ROOMS and f"With: {WRITER}" in out else f"{listed} of the reader's {READER_ROOMS} rooms listed"


def _silent(out: str, facts: dict) -> str:
    return "" if not out.strip() else f"expected no output, got {out[:80]!r}"


def _roster(out: str, facts: dict) -> str:
    """The roster lists everyone in the project, the reader marked as such."""
    handles = [line.split(" ", 1)[0] for line in out.splitlines() if line and not line.startswith(" ")]
    expected = {f"agent-{i:04d}" for i in range(AGENTS)} | {READER, WRITER}
    if not out.startswith("Reachable agents") or len(handles) != len(expected) + 1 or set(handles[1:]) != expected:
        return f"{len(handles) - 1} roster lines, not the project's {len(expected)} agents"
    return "" if f"{READER} (you)" in out else "the roster does not mark the reader"


def _followed(out: str, facts: dict) -> str:
    """Every slice of the follower reports what the peek does."""
    lines = out.splitlines()
    if len(lines) != FOLLOW_WAKES:
        return f"{len(lines)} lines, not one for each of {FOLLOW_WAKES} slices"
    return next((f"slice {i}: {problem}" for i, line in enumerate(lines) if (problem := _unread(line, facts))), "")


# What a hot read is, in the shapes Deck's chat panel runs today
# (deck/internal/chats/handler.go): `--index` for the sidebar and
# `--for-session ... --compact` for a session's page, with the server's
# environment and A2A_NO_COURIER=1 — nothing sets A2A_VERIFIED_INDEX there,
# so the default fold is what Deck runs and it is primary; the verified
# variants are what a host gets by opting in. The CLI's own `status` and
# `inbox --peek --json` ride the same fold, the extension's follower is
# built on the inbox, and `--probe` is Deck's health check, so they are
# gated too. Each command's output must show what the measurement is of:
# a command that errored or returned the wrong thing has no cost worth
# budgeting, so the gate fails it outright, and an empty fold can never
# read as a cheap one.
COMMANDS: dict[str, Command] = {
    "ledger --index --compact": Command(READER, ["ledger", "--index", "--compact"], _index),
    "ledger --for-session --compact": Command(READER, ["ledger", "--for-session", SESSION, "--harness", "codex", "--compact"], _reader_ledger),
    "ledger --compact": Command(READER, ["ledger", "--compact"], _reader_ledger),
    "status": Command(READER, ["status"], _status),
    "inbox --peek --json": Command(READER, ["inbox", "--peek", "--json"], _unread),
    "ledger --probe": Command(READER, ["ledger", "--probe"], _silent),
    "who": Command(READER, ["who"], _roster),
    # The follower is started on a host that is up; its cost is per slice.
    "inbox --follow --json": Command(READER, ["inbox", "--follow", "--json"], _followed,
                                     {"A2A_FOLLOW_MAX_WAKES": str(FOLLOW_WAKES), "A2A_FOLLOW_BACKOFF_S": "0"}, runs=("warm",)),
    # The verified path is what a host gets by opting in; its warm reads
    # serve the index an earlier verified read of that host built.
    "ledger --index --compact [verified]": Command(
        READER, ["ledger", "--index", "--compact"], _index, {"A2A_VERIFIED_INDEX": "1"}, after=("ledger --index --compact [verified]",)),
    "ledger --for-session --compact [verified]": Command(
        READER, ["ledger", "--for-session", SESSION, "--harness", "codex", "--compact"], _reader_ledger,
        {"A2A_VERIFIED_INDEX": "1"}, after=("ledger --index --compact [verified]",)),
}

# Counted budgets at the smallest and the largest palace (1k and 25k sealed
# events), cold and warm: what today's code pays at each, set from
# measurement and not from intent (docs/BENCHMARKS.md has the table). Each
# cell is (at 1k, at 25k). The counts are deterministic, so they are exact;
# parsed carries a little headroom for the digits of a box's moment. Any
# worsening fails every pull request until the budget is consciously moved.
COUNT_BUDGETS: dict[str, tuple[tuple, tuple, tuple, tuple]] = {
    #                                    calls       opened           parsed(MB)    writes
    "ledger --index --compact":         ((4, 52),    (990, 24_990),   (1.1, 25.4),  (79, 1_279)),
    "ledger --index --compact warm":    ((2, 2),     (990, 24_990),   (0.01, 0.01), (0, 0)),
    # A read made for one handle opens the chats that name it alone: the
    # reader's 30 rooms of 90 events, at every size, and 180 for the inbox,
    # which opens each delivered row again to print it. Its relay calls cold
    # are the room's pages and a constant: presence is looked up only for
    # writers another host's key sealed, and a ledger's harnesses only for
    # the members of the chats it lists.
    "ledger --for-session --compact":   ((4, 52),    (90, 90),        (1.1, 25.4),  (37, 37)),
    "ledger --for-session --compact warm": ((2, 2),  (90, 90),        (0.01, 0.01), (3, 3)),
    "ledger --compact":                 ((5, 53),    (90, 90),        (1.1, 25.4),  (36, 36)),
    "ledger --compact warm":            ((2, 2),     (90, 90),        (0.01, 0.01), (3, 3)),
    "status":                           ((2, 50),    (90, 90),        (1.1, 25.4),  (32, 32)),
    "status warm":                      ((2, 2),     (90, 90),        (0.01, 0.01), (0, 0)),
    "inbox --peek --json":              ((4, 52),    (180, 180),      (1.1, 25.4),  (35, 35)),
    "inbox --peek --json warm":         ((4, 4),     (180, 180),      (0.01, 0.01), (3, 3)),
    "ledger --probe":                   ((1, 1),     (0, 0),          (0.01, 0.01), (0, 0)),
    "ledger --probe warm":              ((1, 1),     (0, 0),          (0.01, 0.01), (0, 0)),
    "who":                              ((4, 4),     (0, 0),          (0.13, 0.13), (6, 6)),
    "who warm":                         ((3, 3),     (0, 0),          (0.01, 0.01), (0, 0)),
    # One opening line and two idle minutes: three folds, each with the
    # presence refresh a fold after waits always pays; a wait and a tip per quiet slice.
    "inbox --follow --json warm":                ((61, 61),  (540, 540),      (0.05, 0.05), (0, 0)),
    "ledger --index --compact [verified]":       ((9, 57),   (990, 24_990),   (1.1, 25.4),  (80, 1_280)),
    "ledger --index --compact [verified] warm":  ((6, 6),    (0, 0),          (0.01, 0.01), (0, 0)),
    "ledger --for-session --compact [verified]": ((9, 57),   (990, 24_990),   (1.1, 25.4),  (83, 1_283)),
    "ledger --for-session --compact [verified] warm": ((6, 6), (90, 90),     (0.01, 0.01), (4, 4)),
}

# The scaling law, on the columns that grow with the palace: largest palace
# over smallest, for one reader whose own 90 events never change. The
# columns enforced for a read are the ones that keep the law today. A
# read made for one handle folds only the chats that name it: warm, it is
# flat in every counted column; cold, it is flat in what it opens and
# writes, though a fresh host still lists the whole room once. The
# host-wide `--index` opens every body on the host. A required check that
# fails on main blocks every pull request, so a column that still grows is
# reported, and the count budgets above are what stop it growing worse.
SCALE_BUDGET = 1.5
SCALE_COLUMNS = ("calls", "opened", "parsed", "writes")
OPENS_AND_WRITES = ("opened", "writes")
SCALE_ENFORCED: dict[str, tuple[str, ...]] = {
    "ledger --probe": SCALE_COLUMNS,
    "who": SCALE_COLUMNS,
    "who warm": SCALE_COLUMNS,
    "ledger --for-session --compact": OPENS_AND_WRITES,
    "ledger --for-session --compact warm": SCALE_COLUMNS,
    "ledger --compact": OPENS_AND_WRITES,
    "ledger --compact warm": SCALE_COLUMNS,
    "status": OPENS_AND_WRITES,
    "status warm": SCALE_COLUMNS,
    "inbox --peek --json": OPENS_AND_WRITES,
    "inbox --peek --json warm": SCALE_COLUMNS,
    "inbox --follow --json warm": SCALE_COLUMNS,
    "ledger --index --compact [verified] warm": SCALE_COLUMNS,
    "ledger --for-session --compact [verified] warm": SCALE_COLUMNS,
}
# CPU is reported on the same rows and never enforced: it is a timing
# measure. It shows what the counts cannot — a read that opens nothing and
# still parses the whole room — so a row under 1.5x here is flat in fact.
CPU_FLOOR_S = 0.25  # a difference this small is noise, whatever the ratio

# Backstops at the largest palace, cold and warm: wall at about four times
# today's measured cost, and the follower's own CPU per idle minute (its
# whole run's, the opening fold included, spread over its slices at twelve
# to a minute). A breach here with counted costs in budget is a signal to
# look at the runner, not a regression in the fold.
WALL_BACKSTOP_S: dict[str, float] = {
    "ledger --index --compact": 30.0, "ledger --index --compact warm": 18.0,
    "ledger --for-session --compact": 14.0, "ledger --for-session --compact warm": 3.0,
    "ledger --compact": 25.0, "ledger --compact warm": 3.0,
    "status": 20.0, "status warm": 2.0,
    "inbox --peek --json": 23.0, "inbox --peek --json warm": 4.5,
    "ledger --probe": 1.0, "ledger --probe warm": 1.0,
    "who": 1.0, "who warm": 1.0,
    "inbox --follow --json warm": 15.0,
    "ledger --index --compact [verified]": 60.0, "ledger --index --compact [verified] warm": 5.0,
    "ledger --for-session --compact [verified]": 62.0, "ledger --for-session --compact [verified] warm": 2.5,
}
FOLLOW_CPU_PER_MINUTE_S = 4.5


class Clock:
    """a2a's clock: real time plus the slices the fake relay has served.

    A wait that returns at once leaves the client's two-second host cache
    fresh from one fold of a loop to the next on a fast runner, and expired
    on a slow one, so what the loop pays depended on the machine. In
    production every fold follows a slice of waits, far longer than that
    cache holds: a served wait advances the clock by its slice, and the
    cache is gone at the next fold here too, whatever the runner's speed.
    The harness keeps the real clock for itself."""

    def __init__(self) -> None:
        self.elapsed = 0.0

    def __getattr__(self, name: str):
        return getattr(time, name)

    def perf_counter(self) -> float:
        return time.perf_counter() + self.elapsed


class Meter:
    """What one command paid, counted at the boundary where it is paid."""

    def __init__(self, relay, clock: Clock) -> None:
        self.relay = relay
        self.clock = clock
        self.calls = 0
        self.parsed = 0
        self.served = 0.0  # the fake relay's own CPU: not the client's

    def rpc(self, tool: str, args: dict, timeout: float = 30.0):
        self.calls += 1
        started = time.process_time()
        out = self.relay.call(tool, args)
        if tool == "mempalace_event_wait":
            self.clock.elapsed += args["timeout_ms"] / 1000  # a quiet wait lasts its slice
        self.parsed += len(json.dumps(out))
        self.served += time.process_time() - started
        return out


def _as(handle: str):
    return mock.patch.dict(os.environ, {"A2A_HANDLE": handle})


def _seed_relay(realm: str, events: list[dict]):
    """A FakeLogstream over seeded rows, as the child sees the palace."""
    import test_a2a
    relay = test_a2a.FakeLogstream()
    relay.realm = realm
    relay.events = events
    relay.n = len(events)
    return relay


def _shape(events: list[dict], opener: str, peer: str) -> list[tuple]:
    """What a room's relay rows and boxes say about themselves, minus what
    differs between two rooms of one shape: ids, moments and text."""
    who = {opener: "opener", peer: "peer"}
    out = []
    for e in events:
        inner, why, _, _ = a2a.open_inner(e)
        meta = e["metadata"]
        out.append((e["type"], who.get(e["from_agent"]), who.get(e.get("to_agent"), "room"), e["status"],
                    tuple(sorted(meta)), tuple(sorted(meta["enc"])), why, tuple(sorted(inner)),
                    tuple(who.get(m, m) for m in inner.get("members") or ()), len(inner.get("after") or [])))
    return out


def _drift(sent: list[tuple], fixture: list[tuple]) -> str:
    """Why two rooms of one shape differ: the one `_send` wrote, then the
    one the fixture wrote."""
    rows = [(a, b) for a, b in zip(sent, fixture) if a != b] or [("a room", f"another length: {len(fixture)} rows, not {len(sent)}")]
    return ("cost gate: the fixture no longer writes a room the way _send does, so it would measure a palace that cannot exist.\n"
            + "\n".join(f"  _send:    {a}\n  fixture:  {b}" for a, b in rows[:3]))


def seed(size: int) -> tuple[str, list[dict], str, dict]:
    """A palace of real sealed boxes, paid once: (realm, events, key, facts).

    Every room is a chat the fold accepts: the invitation's id is
    `chat_id_for` the opener's key and a fresh event id, each later event
    names the frontier of its room as its writer folded it, and every body
    is a real box under the host key. The first room is written by `_send`
    itself — the tail of `a2a chat` and `a2a reply` — and the second by
    this fixture, and the gate stops unless the two have one shape, so the
    fixture cannot drift from the send path quietly. (Every room through
    `_send` is not an option: it re-lists the room for each event, which
    costs a scan of the palace here, and the seed would be quadratic.)

    Most of the palace is unrelated: `agent-NNNN` handles talking to each
    other, ROOM_EVENTS to a room. The reader has READER_ROOMS rooms
    written by `alice`, an invitation and two messages each, all unread,
    spread through the palace rather than piled at one end, so no read
    looks cheap by stopping early.
    """
    import test_a2a
    relay = test_a2a.FakeLogstream()
    home = Path(tempfile.mkdtemp(prefix="a2a-cost-gate-seed-"))
    patches = [
        mock.patch.object(a2a, "STATE_DIR", home),
        mock.patch.object(a2a, "KEY_DIR", home / "host"),
        mock.patch.object(a2a.socket, "gethostname", return_value="hostA"),
        mock.patch.object(a2a, "_rpc", side_effect=lambda tool, args, timeout=30.0: relay.call(tool, args)),
        mock.patch.dict(os.environ, {"A2A_NO_COURIER": "1", "A2A_TMUX_SOCKETS": "/s",
                                     "NOISEDECK_SESSION_ID": SESSION, "NOISEDECK_PROJECT_ID": PROJECT[0]}),
    ]
    try:
        for p in patches:
            p.start()
        a2a.key_init()
        mine = a2a.require_host_key()
        a2a.append("key.announce", a2a.ROOM_KEYS, to="*", status="ready",
                   metadata={"host": "hostA", "alg": a2a.HOST_KEY_ALG, "fingerprint": mine.fingerprint,
                             "public_key": base64.b64encode(mine.public).decode()})

        def presence(handle: str, session: str | None = None) -> None:
            fields = {"handle": handle, "harness": "codex", "native_session": f"thread-{handle}", "host": "hostA",
                      "project_id": PROJECT[0], "project_name": PROJECT[1], "pane": {"socket": "/s", "pane": "%2"}}
            if session:
                fields["deck_session"] = session  # what --for-session resolves by
            with _as(handle):
                meta = a2a.signed_presence("agent.online", fields)
                a2a.append("agent.online", a2a.ROOM_PRESENCE, to="*", status="ready", metadata=meta)

        def row(sender: str, type_: str, cid: str, to: str, text: str, *, after=(), eid=None, **fields) -> str:
            """One event, as `_send` appends it: a box sealed to this host
            itself (every member is local), under the row that carries it."""
            with _as(sender):
                meta = {"host": "hostA", "lifecycle": "hosted", **fields}
                body, meta["enc"] = a2a.seal_body(text, type_, cid, to, {"hostA": {"status": "self"}}, meta, after=list(after), eid=eid)
                a2a.append(type_, a2a.ROOM_CHAT, to=to, correlation_id=cid, body=body, status="open", metadata=meta)
                return meta["enc"]["eid"]

        def by_send(opener: str, peer: str, texts: list[str]) -> None:
            """A room through the send path itself."""
            with _as(opener):
                cid = a2a._send(a2a.new_chat_id(), texts[0], type_="chat.invite", to=peer, members=[opener, peer])["correlation_id"]
            for m, text in enumerate(texts[1:]):
                with _as(opener if m % 2 else peer):
                    a2a._send(cid, text)

        def by_fixture(opener: str, peer: str, texts: list[str], replies: bool = True) -> str:
            """The same room, written without re-listing the palace per event.
            With `replies` the two alternate; without, the opener writes all."""
            eid = secrets.token_hex(16)  # what _send draws for an invitation
            cid = a2a.chat_id_for(mine.fingerprint, eid)
            follows = row(opener, "chat.invite", cid, peer, texts[0], eid=eid, members=[opener, peer])
            for m, text in enumerate(texts[1:]):
                sender = opener if not replies or m % 2 else peer
                follows = row(sender, "chat.message", cid, peer if sender == opener else opener, text, after=[follows])
            return cid

        for i in range(AGENTS):
            presence(f"agent-{i:04d}")
        presence(WRITER)
        presence(READER, SESSION)

        events = relay.events
        unrelated = max((size - READER_ROOMS * READER_ROWS) // ROOM_EVENTS, 2)
        reader_rooms: list[str] = []
        sent: tuple[list, tuple[str, str]] = ([], ("", ""))  # the room _send wrote, for the shape check
        for u in range(unrelated):
            opener, peer = f"agent-{(u * 2) % AGENTS:04d}", f"agent-{(u * 2 + 1) % AGENTS:04d}"
            texts = [f"hi {u}"] + [f"u {u}/{m}" for m in range(ROOM_EVENTS - 1)]
            before = len(events)
            if u == 0:
                by_send(opener, peer, texts)
                sent = (events[before:], (opener, peer))
            else:
                by_fixture(opener, peer, texts)
                if u == 1:
                    real, fixture = _shape(sent[0], *sent[1]), _shape(events[before:], opener, peer)
                    if real != fixture:
                        raise SystemExit(_drift(real, fixture))
            while len(reader_rooms) * unrelated // READER_ROOMS == u:
                r = len(reader_rooms)
                reader_rooms.append(by_fixture(WRITER, READER, [f"hello {r}", f"message {r}a", f"message {r}b"], replies=False))
        # The key every box in this palace is sealed to and signed by. A
        # command runs under this same key, as a host's own commands do;
        # a fresh key per command would seal nothing open and every box
        # would be paid for as a failed decryption.
        key = (home / "host" / a2a.HOST_KEY_NAME).read_text()
        facts = {"rooms": unrelated + READER_ROOMS, "sealed": unrelated * ROOM_EVENTS + READER_ROOMS * READER_ROWS,
                 "reader_rooms": reader_rooms}
        return relay.realm, [dict(e) for e in events], key, facts
    finally:
        for p in reversed(patches):
            p.stop()
        shutil.rmtree(home, ignore_errors=True)


def child_main(argv: list[str]) -> int:
    """One command, in this fresh interpreter, over a loaded palace.

    Invoked by run_command() as `cost_gate.py --child PALACE.json HANDLE
    STATE_DIR ARGV...`; the JSON cost record is the last line of stdout.
    A fresh process is the only honest cold run: a2a keeps about a dozen
    module-level memos, and resetting them by hand here would rot as they
    are added, and the gate would fail open. This way it cannot.
    """
    palace_path, handle, state_dir, *command = argv
    palace = json.loads(Path(palace_path).read_text())
    home = Path(state_dir)
    clock = Clock()
    meter = Meter(_seed_relay(palace["realm"], palace["events"]), clock)
    out = io.StringIO()
    with _as(handle), mock.patch.object(a2a, "STATE_DIR", home), mock.patch.object(a2a, "KEY_DIR", home / "host"), \
            mock.patch.object(a2a, "time", clock), mock.patch.object(a2a.socket, "gethostname", return_value="hostA"), \
            mock.patch.dict(os.environ, {"A2A_NO_COURIER": "1", "A2A_TMUX_SOCKETS": "/s",
                                         "NOISEDECK_SESSION_ID": SESSION, "NOISEDECK_PROJECT_ID": PROJECT[0]}), \
            mock.patch.object(a2a, "_rpc", side_effect=meter.rpc), redirect_stdout(out), \
            mock.patch.object(a2a, "open_inner", wraps=a2a.open_inner) as opened:
        cpu, started, code = time.process_time(), time.perf_counter(), 0
        try:
            a2a.main(list(command))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
        cost = {"wall": time.perf_counter() - started, "cpu": time.process_time() - cpu - meter.served,
                "calls": meter.calls, "opened": opened.call_count, "parsed": meter.parsed, "exit": code}
    print(json.dumps({**cost, "out": out.getvalue()}))
    return 0


def _tree_stamp(home: Path) -> dict:
    """Every file under `home` with the identity a rewrite changes."""
    return {str(p.relative_to(home)): (p.stat().st_ino, p.stat().st_mtime_ns)
            for p in home.rglob("*") if p.is_file()}


def bootstrap_key(home: Path, key: str) -> None:
    """What bootstrap makes before any agent's first turn, so no command is
    charged for it: this host's key (the one the palace is sealed under),
    the empty pre-sealing record that goes with a key, and the project
    registration."""
    (home / "host").mkdir(parents=True, exist_ok=True)
    (home / "host" / a2a.HOST_KEY_NAME).write_text(key)
    (home / "host" / a2a.LEGACY_IDS_NAME).write_text("")
    with mock.patch.object(a2a, "STATE_DIR", home), mock.patch.object(a2a, "KEY_DIR", home / "host"):
        a2a.write_state(a2a.session_label_file(SESSION), {"display_name": "", "project_id": PROJECT[0], "project_name": PROJECT[1]})


def run_command(command: Command, *, palace: Path, home: Path) -> tuple[dict, Path]:
    """Run one CLI command as its handle in a fresh process over `home`;
    (what it paid, the state directory it ran over).

    The child gets a clean environment: whatever a2a or Deck variables the
    shell that runs the gate carries would select another fold.
    """
    before = _tree_stamp(home)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A2A_", "NOISEDECK_"))}
    proc = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--child", str(palace), command.handle, str(home), *command.argv],
                          capture_output=True, text=True, timeout=900, cwd=str(Path(__file__).parent), env={**env, **command.env})
    try:
        cost = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise RuntimeError(f"child for {command.argv} failed rc={proc.returncode}:\n{proc.stderr[-3000:]}") from None
    cost["writes"] = len(set(_tree_stamp(home).items()) - set(before.items()))
    return cost, home


def fresh_host(palace: Path) -> Path:
    """A state directory holding only what bootstrap makes: no mirror, no
    presence state, nothing a host that is up would have."""
    home = Path(tempfile.mkdtemp(prefix="a2a-cost-gate-state-"))
    bootstrap_key(home, json.loads(palace.read_text())["key"])
    return home


def host_that_is_up(palace: Path) -> Path:
    """A host that is up: bootstrap, then `who` and `--index` once, as every
    Deck host's panel has run them. What they leave — presence state, the
    room mirrors, a chat-host record per chat — is what its later reads
    find on disk. A copy per warm run, so no warm read sees another's."""
    home = fresh_host(palace)
    for label in ("who", "ledger --index --compact"):
        run_command(COMMANDS[label], palace=palace, home=home)
    return home


def _shown(column: str, value) -> str:
    """A scale row's ends as the results table shows them: parsed as MB,
    CPU as seconds, the counted columns as they are."""
    if column == "parsed":
        return f"{value / 1e6:.2f} MB"
    return f"{value:.3f}s" if column == "cpu" else f"{value:d}"


def _budget_failures(label: str, cost: dict, at: int, backstops: bool) -> list[str]:
    """How `cost` exceeds its budgets at the palace end `at` names: 0 for
    the smallest, 1 for the largest. Wall is checked at the largest alone."""
    calls, opened, parsed, writes = (column[at] for column in COUNT_BUDGETS[label])
    reasons = []
    if cost["calls"] > calls:
        reasons.append(f"{label}: {cost['calls']} relay calls > {calls}")
    if cost["opened"] > opened:
        reasons.append(f"{label}: {cost['opened']} bodies opened > {opened}")
    if cost["parsed"] > parsed * 1e6:
        reasons.append(f"{label}: {cost['parsed'] / 1e6:.2f} MB parsed > {parsed} MB")
    if cost["writes"] > writes:
        reasons.append(f"{label}: {cost['writes']} state writes > {writes}")
    if backstops and cost["wall"] > WALL_BACKSTOP_S[label]:
        reasons.append(f"{label}: {cost['wall']:.2f}s > {WALL_BACKSTOP_S[label]}s backstop")
    return reasons


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        return child_main(sys.argv[2:])
    try:
        import nacl.public, nacl.signing  # noqa: F401
    except ImportError:
        print("cost gate: PyNaCl is not installed; every body is sealed, so nothing here can run", file=sys.stderr)
        return 2
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--quick", action="store_true", help="the smallest palace alone")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--measure", action="store_true", help="report every count, enforce no count budget")
    args = ap.parse_args()
    sizes = [QUICK_SIZE] if args.quick else list(SIZES)

    results: list[dict] = []
    failures: list[str] = []
    per_size: dict[int, dict[str, dict]] = {}
    for size in sizes:
        started = time.perf_counter()
        realm, events, key, facts = seed(size)
        seed_s = time.perf_counter() - started
        palace = Path(tempfile.mkdtemp(prefix="a2a-cost-gate-")) / "palace.json"
        palace.write_text(json.dumps({"realm": realm, "events": events, "key": key, **facts}))
        per_size[size] = {}
        settled = host_that_is_up(palace)
        try:
            for label, command in COMMANDS.items():
                for run in command.runs:
                    suffix = "" if run == "cold" else f" {run}"
                    home = fresh_host(palace) if run == "cold" else Path(tempfile.mkdtemp(prefix="a2a-cost-gate-warm-"))
                    try:
                        if run != "cold":
                            shutil.copytree(settled, home, dirs_exist_ok=True)
                            for prior in command.after:
                                run_command(COMMANDS[prior], palace=palace, home=home)
                        cost = run_command(command, palace=palace, home=home)[0]
                    finally:
                        shutil.rmtree(home, ignore_errors=True)
                    per_size[size][label + suffix] = cost
                    if cost["exit"] != 0:
                        failures.append(f"{label + suffix}@{size}: exited {cost['exit']}: {cost['out'].strip()[-200:]}")
                    problem = command.check(cost["out"], facts) if cost["exit"] == 0 else "not run"
                    if problem:
                        failures.append(f"{label + suffix}@{size}: {problem}")
                    results.append({"scenario": f"{label + suffix}@{size}", "sealed": facts["sealed"], "seed_s": round(seed_s, 1),
                                    **{k: (round(v, 3) if isinstance(v, float) else v) for k, v in cost.items() if k != "out"}})
        finally:
            shutil.rmtree(palace.parent, ignore_errors=True)
            shutil.rmtree(settled, ignore_errors=True)

    largest = sizes[-1]
    if not args.measure:
        # Both ends; --quick has one, and enforces that end's budgets.
        ends = {sizes[0]: 0}
        ends.setdefault(largest, 1)
        for size, at in ends.items():
            for label, cost in per_size[size].items():
                failures.extend(_budget_failures(label, cost, at, backstops=size == largest))
        per_minute = per_size[largest]["inbox --follow --json warm"]["cpu"] * IDLE_MINUTE / FOLLOW_WAKES
        if per_minute > FOLLOW_CPU_PER_MINUTE_S:
            failures.append(f"follower: {per_minute:.2f}s CPU per idle minute > {FOLLOW_CPU_PER_MINUTE_S}s backstop")
    scale_results: list[dict] = []
    if len(sizes) > 1:
        small = sizes[0]
        for label in per_size[small]:
            for column in (*SCALE_COLUMNS, "cpu"):
                lo, hi = per_size[small][label][column], per_size[largest][label][column]
                ratio = (hi / lo) if lo else (0.0 if hi == 0 else float("inf"))
                ok = ratio <= SCALE_BUDGET or (hi <= 1 if column != "cpu" else hi <= lo + CPU_FLOOR_S)
                enforced = not args.measure and column in SCALE_ENFORCED.get(label, ())
                scale_results.append({"scenario": f"scale {label} {column}", "column": column, "small": lo, "large": hi,
                                      "ratio": round(ratio, 2), "ok": ok, "enforced": enforced})
                if not ok and enforced:
                    failures.append(f"scale {label} {column}: {lo} -> {hi} ({ratio:.1f}x, budget {SCALE_BUDGET}x)")

    ok = not failures
    if args.as_json:
        print(json.dumps({"ok": ok, "results": results, "scale": scale_results}, indent=2))
    else:
        print(f"{'scenario':56} {'wall':>7} {'cpu':>7} {'calls':>6} {'opened':>7} {'MB':>6} {'writes':>6}")
        for r in results:
            print(f"{r['scenario']:56} {r['wall']:7.3f} {r['cpu']:7.3f} {r['calls']:6d} {r['opened']:7d} {r['parsed'] / 1e6:6.2f} {r['writes']:6d}")
        for r in scale_results:
            verdict = "PASS" if r["ok"] else "FAIL" if r["enforced"] else "REPORTED"
            print(f"{r['scenario']:56} {_shown(r['column'], r['small']):>10} -> {_shown(r['column'], r['large']):<10} {r['ratio']:5.1f}x  {verdict}")
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

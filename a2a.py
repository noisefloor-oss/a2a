#!/usr/bin/env python3
"""a2a — real-time agent-to-agent chat over the MemPalace Logstream.

One file, standard library only, so every harness on every host runs the
same thing. The Logstream is the wire; this is the phone.

    a2a who                      reachable agents in your Deck project
    a2a chat <peer> <text>       open or continue a chat in the selected project
    a2a inbox                    unread messages, acknowledged on read
    a2a wait --notify            wake on unread mail without displaying or reading it
    a2a wait [--chat ID]         block until something arrives for me
    a2a reply <chat> <text>      send into a chat you are in
    a2a end <chat> [why]         end it for everyone if you opened it; otherwise leave
    a2a courier                  per-host native delivery daemon

Identity comes from A2A_HANDLE, else from the harness session this process
runs under. Presence, chats and messages are immutable Logstream events.
Deck registers the project used for discovery and new contact; existing
chat membership still determines who can read and reply.
"""

from __future__ import annotations

A2A_VERSION = "0.2.12"


import argparse
import base64
import calendar
import concurrent.futures
import contextlib
import hashlib
import fcntl
import functools
import json
import math
import os
import re
import secrets
import socket
import shutil
import sqlite3
import threading
import tempfile
import textwrap
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def _verify_timed(name):
    def decorate(function):
        @functools.wraps(function)
        def timed(*args, **kwargs):
            if os.environ.get("A2A_VERIFY_PROFILE") != "1":
                return function(*args, **kwargs)
            started = time.perf_counter()
            try:
                return function(*args, **kwargs)
            finally:
                print(json.dumps({"verify_phase": name, "seconds": round(time.perf_counter() - started, 6)}), file=sys.stderr)
        return timed
    return decorate


MCP_URL = os.environ.get("A2A_MCP_URL", "http://127.0.0.1:8766/mcp")
# The relay palace may require a bearer token when its host exposes it to a
# tailnet; the same token is what the peer writes into its peers.json.
MCP_TOKEN = os.environ.get("A2A_MCP_TOKEN", "")
STREAM = os.environ.get("A2A_STREAM", "a2a")
ROOM_PRESENCE = "presence"
ROOM_CHAT = "chat"
ROOM_KEYS = "keys"
STATE_DIR = Path(os.environ.get("A2A_STATE_DIR", "") or Path.home() / ".a2a")
# The host key and the pins are per host, shared by every agent on it; they
# live beside the per-agent state unless you keep them elsewhere.
KEY_DIR = Path(os.environ.get("A2A_KEY_DIR", "") or STATE_DIR)
WAIT_MAX_MS = 300_000
PRESENCE_TTL_S = 6 * 3600
# The scan is a backstop: every a2a harness announces lifecycle presence
# from hooks or the extension, so the heartbeat only has to keep
# hook-less or crashed agents discoverable. Thirty minutes, with an
# hour before a scan reads stale, cuts scan volume six-fold. A courier
# that watches an agent vanish still publishes the changed digest at
# once; what the hour bounds is only the scan-only case of an agent
# whose pane died while its courier went down with it.
SCAN_TTL_S = 60 * 60
SCAN_REFRESH_S = 30 * 60
CODEX_OWNER_TTL_S = 10 * 60
CLOSE_TIMEOUT_S = 10 * 60
WAKE_BODY_CHARS = 400
COURIER_RETRY_S = 60
HOLD_S = 24 * 3600  # how long an event that cannot be verified yet is kept for its dependencies to arrive
HOLD_OBSERVATIONS_MAX = 4000
_FIRST_SEEN_UNVERIFIED: dict[str, float] | None = None
_OBSERVATION_LOCAL = threading.local()


def _read_first_seen_unverified() -> dict[str, float]:
    stored = read_state("first-seen-unverified.json")
    observed = stored.get("observed", stored)
    if not isinstance(observed, dict):
        return {}
    return {
        key: value for key, value in observed.items()
        if isinstance(key, str) and "|" in key and isinstance(value, (int, float)) and not isinstance(value, bool)
    }


def _first_seen_unverified() -> dict[str, float]:
    global _FIRST_SEEN_UNVERIFIED
    if _FIRST_SEEN_UNVERIFIED is None:
        _FIRST_SEEN_UNVERIFIED = _read_first_seen_unverified()
    return _FIRST_SEEN_UNVERIFIED


def _observation_key(event: dict) -> str:
    event_id = event.get("id")
    key = event_id if isinstance(event_id, str) and event_id else hashlib.sha256(_canonical(event)).hexdigest()
    return f"{me()}|{key}"


def _hold_expired(event: dict, *, observe: bool = True) -> bool:
    """Whether an unverified event has exhausted its local observation hold.

    The relay timestamp describes the event, not when this replica first saw
    it. Keeping that first sighting prevents a late replication with an old
    or missing created_at from passing the cursor before its dependencies.
    The bounded record persists across one-shot commands and is cached within
    each process, with one locked read-merge-write per observation scan.
    The durable observation cursor, not an unbounded tombstone history,
    prevents expired events from starting another hold on a later scan.
    A reader that files nothing under its own name starts no hold: what it
    has not seen is not expired, and nothing is written.
    """
    global _FIRST_SEEN_UNVERIFIED
    in_transition = getattr(_OBSERVATION_LOCAL, "active", False)
    observed = _OBSERVATION_LOCAL.observed if in_transition else _first_seen_unverified()
    now = time.time()
    key = _observation_key(event)
    first = observed.get(key)
    if first is not None:
        return now - first >= HOLD_S
    if not observe:
        return False
    if in_transition:
        if _OBSERVATION_LOCAL.owner_count >= HOLD_OBSERVATIONS_MAX:
            return False
        observed[key] = now
        _OBSERVATION_LOCAL.observed = observed
        _OBSERVATION_LOCAL.owner_count += 1
        _FIRST_SEEN_UNVERIFIED = observed
        return False
    prefix = f"{me()}|"
    if sum(key.startswith(prefix) for key in observed) >= HOLD_OBSERVATIONS_MAX:
        _reclaim_observations()

    # A new observation is merged under the same lock that protects the
    # atomic rename. Another process may have observed this event earlier or
    # filled the map since this process loaded it.
    with open(_state_path("first-seen-unverified.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        observed = _read_first_seen_unverified()
        first = observed.get(key)
        if first is not None:
            _FIRST_SEEN_UNVERIFIED = observed
            return now - first >= HOLD_S
        if sum(key.startswith(prefix) for key in observed) >= HOLD_OBSERVATIONS_MAX:
            _FIRST_SEEN_UNVERIFIED = observed
            return False
        observed[key] = now
        write_state("first-seen-unverified.json", {"observed": observed})
        _FIRST_SEEN_UNVERIFIED = observed
        fcntl.flock(lock, fcntl.LOCK_UN)
    return False


def _settle_observation(event: dict, *, inbox: bool = False, persist: bool = True) -> None:
    """Settle an event before releasing its observation slot.

    Observation reclamation advances only its own cursor. Inbox advancement
    separately checks that every earlier message is read or expired.
    """
    global _FIRST_SEEN_UNVERIFIED
    event_id = event.get("id")
    key = _observation_key(event)
    cursor_name = inbox_cursor_name() if inbox else observation_cursor_name()
    if persist:
        write_state(cursor_name, {"version": INBOX_CURSOR_VERSION, "cursor": event_id,
                                  "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    if getattr(_OBSERVATION_LOCAL, "active", False):
        observed = _OBSERVATION_LOCAL.observed
        if key in observed:
            del observed[key]
            _OBSERVATION_LOCAL.owner_count -= 1
        _OBSERVATION_LOCAL.observed = observed
        _FIRST_SEEN_UNVERIFIED = observed
        return
    with open(_state_path("first-seen-unverified.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        observed = _read_first_seen_unverified()
        if key in observed:
            del observed[key]
            write_state("first-seen-unverified.json", {"observed": observed})
        _FIRST_SEEN_UNVERIFIED = observed
        fcntl.flock(lock, fcntl.LOCK_UN)


def _reset_observations() -> None:
    """Drop observations orphaned by a relay reset before admitting new history."""
    global _FIRST_SEEN_UNVERIFIED
    if getattr(_OBSERVATION_LOCAL, "active", False):
        write_state(observation_recovery_name(), {"dirty": True, "reset": True})
    write_state(inbox_cursor_name(), {})
    write_state(observation_cursor_name(), {})
    if getattr(_OBSERVATION_LOCAL, "active", False):
        observed = {key: value for key, value in _OBSERVATION_LOCAL.observed.items() if not key.startswith(f"{me()}|")}
        _OBSERVATION_LOCAL.observed = observed
        _OBSERVATION_LOCAL.owner_count = 0
        _FIRST_SEEN_UNVERIFIED = observed
        return
    with open(_state_path("first-seen-unverified.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        observed = _read_first_seen_unverified()
        observed = {key: value for key, value in observed.items() if not key.startswith(f"{me()}|")}
        write_state("first-seen-unverified.json", {"observed": observed})
        _FIRST_SEEN_UNVERIFIED = observed
        fcntl.flock(lock, fcntl.LOCK_UN)


def _release_observations(events: list[dict]) -> None:
    _release_observation_keys({_observation_key(event) for event in events})


def _release_observation_keys(keys: set[str]) -> None:
    """Release observation slots without moving either cursor."""
    global _FIRST_SEEN_UNVERIFIED
    if getattr(_OBSERVATION_LOCAL, "active", False):
        previous = _OBSERVATION_LOCAL.observed
        observed = {key: value for key, value in previous.items() if key not in keys}
        _OBSERVATION_LOCAL.observed = observed
        _OBSERVATION_LOCAL.owner_count -= len(previous) - len(observed)
        _FIRST_SEEN_UNVERIFIED = observed
        return
    with open(_state_path("first-seen-unverified.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        observed = _read_first_seen_unverified()
        remaining = {key: value for key, value in observed.items() if key not in keys}
        if len(remaining) != len(observed):
            write_state("first-seen-unverified.json", {"observed": remaining})
        _FIRST_SEEN_UNVERIFIED = remaining
        fcntl.flock(lock, fcntl.LOCK_UN)


COURIER_MAX_ATTEMPTS = 3
NUDGE_AFTER_S = 300  # a native delivery this old and still unread earns one reminder
NUDGE_TTL_S = 24 * 3600  # beyond this a reminder is stale, not helpful
NUDGE_MAX_ATTEMPTS = 3  # a reminder whose rung refuses is retried, then given up
HARNESS_COMMS = {
    "claude": "claude",
    "codex": "codex",
    "pi": "pi",
    "omp": "omp",
    "kimi-code": "kimi",
    "kimi": "kimi",
    "opencode": "opencode",
}
DEFAULT_TMUX_SOCKETS = ("/run/noisedeck/tmux.sock",)


# ── Logstream transport ─────────────────────────────────────────────────────


class LogstreamError(RuntimeError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code  # the JSON-RPC error code, when the relay answered with one


class _NoRelayRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # A relay credential authorizes one endpoint, never its redirect target.
        return None


MCP_OPENER = urllib.request.build_opener(_NoRelayRedirect())
LOCAL_MCP_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRelayRedirect())


def relay_opener():
    # A proxy environment must not move the local request or its bearer off-host.
    if MCP_URL == "http://127.0.0.1:8766/mcp":
        return LOCAL_MCP_OPENER
    return MCP_OPENER


def relay_token() -> str:
    # Deck sanitizes harness environments. Its unconfined, single-owner
    # deployment provisions this credential in the shared agent home instead
    # of passing a secret through env(1)'s command-line assignments.
    if MCP_TOKEN or "A2A_MCP_TOKEN" in os.environ:
        return MCP_TOKEN
    # Never send the local relay credential to a caller-selected destination.
    if MCP_URL != "http://127.0.0.1:8766/mcp":
        return ""
    path = Path.home() / ".a2a" / "relay-token"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ""
    except OSError:
        raise LogstreamError("local relay credential cannot be opened safely") from None
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise LogstreamError("local relay credential must be an owner-only regular file")
            token = source.read(8193)
            if len(token) > 8192 or any(c in token for c in "\r\n\0"):
                raise LogstreamError("local relay credential is malformed")
            return token
    except (OSError, UnicodeError):
        raise LogstreamError("local relay credential cannot be read") from None


def _rpc(tool: str, arguments: dict, timeout: float = 30.0) -> dict:
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }
    ).encode()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    token = relay_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(MCP_URL, data=payload, headers=headers)
    try:
        with relay_opener().open(request, timeout=timeout) as response:
            document = json.loads(response.read())
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise LogstreamError(f"logstream unreachable at {MCP_URL}: {exc}") from exc
    if "error" in document:
        error = document["error"]
        raise LogstreamError(str(error), code=error.get("code") if isinstance(error, dict) else None)
    content = document.get("result", {}).get("content") or []
    text = "".join(part.get("text", "") for part in content if part.get("type") == "text")
    try:
        result = json.loads(text) if text else {}
    except ValueError:
        raise LogstreamError(f"{tool}: non-JSON reply: {text[:200]}")
    if isinstance(result, dict) and result.get("error"):
        raise LogstreamError(f"{tool}: {result['error']}")
    return result


def append(type_: str, room: str, to: str | None = None, **fields) -> dict:
    arguments = {"type": type_, "stream": STREAM, "room": room, "from_agent": me()}
    if to:
        arguments["to_agent"] = to
    arguments.update({k: v for k, v in fields.items() if v not in (None, "", {}, [])})
    result = _rpc("mempalace_event_append", arguments)
    return result.get("event", result)


PAGE = 500

# A one-shot read command folds the logstream once and exits: snapshot
# mode lists each filter set once per process. Long-running loops never
# enable it — the courier's and wait's whole job is seeing what arrives
# next. Both list rooms through the on-disk mirror below; see mirrored_reads.
_EVENTS_SNAPSHOT: dict | None = None
_VERIFIED_CHATS_SNAPSHOT: dict | None = None
_MIRROR_READS = False
# The derived placement state serves one derivation per snapshot; see the
# derived presence state section below.
_PRESENCE_STATE_MEMO: dict = {"derived": None, "at": 0.0}


@contextlib.contextmanager
def mirrored_reads():
    """Whole-room listings read the mirror for the duration.

    Every command and every long-running loop opts in: a relay page costs
    tenths of a second once a room has grown, and each of them folds a whole
    room more than once or keeps folding it. A caller that lists a room once
    and is done still reads the relay as it holds the room, so it never
    depends on what an earlier listing mirrored.
    """
    global _MIRROR_READS
    previous = _MIRROR_READS
    _MIRROR_READS = True
    try:
        yield
    finally:
        _MIRROR_READS = previous


def snapshot_events() -> None:
    """List and verify each room once until release_events; for one-shot reads."""
    global _EVENTS_SNAPSHOT, _VERIFIED_CHATS_SNAPSHOT
    _EVENTS_SNAPSHOT = {}
    _VERIFIED_CHATS_SNAPSHOT = {}
    _PRESENCE_STATE_MEMO.update(derived=None, at=0.0)
    _PRESENCE_SCOPED_SNAPSHOT.clear()


def release_events() -> None:
    """Read live again."""
    global _EVENTS_SNAPSHOT, _VERIFIED_CHATS_SNAPSHOT
    _EVENTS_SNAPSHOT = None
    _VERIFIED_CHATS_SNAPSHOT = None
    _PRESENCE_STATE_MEMO.update(derived=None, at=0.0)
    _PRESENCE_SCOPED_SNAPSHOT.clear()


_WINDOW_REFUSED = False


def _windowed_pages(filters: dict, keep_from: str | None, since: str | None = None, checkpoint=None) -> list[dict]:
    """The listing that fills or continues a mirror.

    A retention-bounded mirror asks the relay for its window alone: paging
    history it would drop on arrival cost sixty pages at thirty thousand
    presence events, for a roster that reads six hours. A relay that refuses
    the window filter is not asked again in this process.
    """
    global _WINDOW_REFUSED
    if keep_from is not None and not _WINDOW_REFUSED:
        try:
            return _paged_events({**filters, "since_created_at": keep_from}, since=since, checkpoint=checkpoint)
        except LogstreamError as exc:
            # Only the relay's own refusal of this filter means it does not
            # know it; a complaint about the value is a fault like any other.
            if exc.code != -32602 or "Unknown parameter 'since_created_at'" not in str(exc):
                raise
            _WINDOW_REFUSED = True
    return _paged_events(filters, since=since, checkpoint=checkpoint)


def list_events(**filters) -> list[dict]:
    """Every matching event, oldest first, paged through to the tip.

    The server returns at most 500 per call; a fold that stopped there
    would freeze presence and chats once a room outgrew one page.
    """
    cursor = "since_event_id" in filters or "since_created_at" in filters
    key = tuple(sorted(filters.items()))
    if not cursor and _EVENTS_SNAPSHOT is not None and key in _EVENTS_SNAPSHOT:
        return list(_EVENTS_SNAPSHOT[key])
    events = _read_events(dict(filters))
    if not cursor and _EVENTS_SNAPSHOT is not None:
        _EVENTS_SNAPSHOT[key] = list(events)
    return events


def _read_events(filters: dict) -> list[dict]:
    filters.setdefault("stream", STREAM)
    filters["limit"] = PAGE
    if "since_event_id" in filters or "since_created_at" in filters:
        # A caller's cursor asks the relay what came after it: a mirror only
        # knows what it has already synced, so it can never answer that.
        return _paged_events(filters)
    if not _MIRROR_READS and _EVENTS_SNAPSHOT is None:
        return _paged_events(filters)
    cache = _EventsCache(filters)
    doc = cache.read_doc()
    events = doc["events"] if doc else []
    tip = (doc or {}).get("tip") or {}
    tip_id = tip.get("id") if isinstance(tip, dict) else tip
    if cache.keep_from is not None and any(str(e.get("created_at") or "") < cache.keep_from for e in events):
        # A retention-bounded mirror only shrinks when something is written;
        # with no delta this read is the one chance to drop what the
        # retention outlived. The relay tip is kept beside the events, not
        # derived from their last survivor, so trimming every retained row
        # still resumes from the tip instead of re-reading history.
        events = [e for e in events if str(e.get("created_at") or "") >= cache.keep_from]
        cache.write(events, tip=tip)
    cursor = tip_id or (events[-1]["id"] if events else None)
    try:
        delta = _windowed_pages(filters, cache.keep_from, cursor, checkpoint=_mirror_checkpoint(cache, False, events))
    except LogstreamError:
        if cursor is None:
            raise
        # The palace no longer knows the cached cursor: it was reset (or
        # this state dir moved palaces). Its rooms are re-listed whole.
        delta = None
    if delta is None:
        events = _windowed_pages(filters, cache.keep_from, checkpoint=_mirror_checkpoint(cache, True))
        cache.replace(events, tip={"id": events[-1]["id"], "seq": events[-1].get("seq")} if events else None)
    elif delta:
        events.extend(delta)
    return events


# A fold reads a room in append order, oldest first. MemPalace 3.10.0 lists
# newest first when no cursor is given unless asked for the order, and a
# relay from 3.8.0 refuses the asking as an unknown parameter; every listing
# asks, and a relay that refused is not asked again in this process until
# it lists out of order, which is what its upgrade looks like from here.
_ORDER_REFUSED = False
_UNORDERED = "the relay listed events out of append order; nothing was read"


def _list_page(filters: dict) -> list[dict]:
    global _ORDER_REFUSED
    if not _ORDER_REFUSED:
        try:
            return _rpc("mempalace_event_list", {**filters, "order": "asc"}).get("events") or []
        except LogstreamError as exc:
            if exc.code != -32602 or "Unknown parameter 'order'" not in str(exc):
                raise
            _ORDER_REFUSED = True
    return _rpc("mempalace_event_list", filters).get("events") or []


def _paged_events(filters: dict, since: str | None = None, checkpoint=None) -> list[dict]:
    global _ORDER_REFUSED
    if since is not None:
        filters = {**filters, "since_event_id": since}
    try:
        return _pages_in_order(dict(filters), checkpoint)
    except LogstreamError as exc:
        if str(exc) != _UNORDERED or not _ORDER_REFUSED:
            raise
        _ORDER_REFUSED = False  # ask once more; a relay that still refuses and still misorders raises below
        return _pages_in_order(dict(filters), checkpoint)

def _paged_events_relaxed(filters: dict, since: str | None, on_reset=None) -> list[dict]:
    """A listing from a caller-held cursor, surviving a reset palace: the
    relay refuses a cursor it no longer knows, and a reader's only honest
    fallback is the whole room, from which its cursor is re-derived. The
    ack trail lives on the relay too, so after a reset everything reads
    as unread — the true state of a reset world."""
    if since is None:
        # A reader with no cursor yet wants the whole room, which is a
        # whole-room listing: the mirror serves it, a page at the relay does not.
        return list_events(**filters)
    try:
        return _paged_events(dict(filters), since=since)
    except LogstreamError as exc:
        if not _cursor_refused(exc):
            raise
        if on_reset is not None:
            on_reset()
        return _paged_events(dict(filters))



_MIRROR_CHECKPOINT_PAGES = 10


def _mirror_checkpoint(cache: "_EventsCache", replace: bool, base: list[dict] | None = None):
    checkpointed = False

    def checkpoint(page: list[dict], count: int, done: bool) -> None:
        nonlocal checkpointed
        if not page and not replace:
            return
        if not done and count % _MIRROR_CHECKPOINT_PAGES:
            return
        tip = {"id": page[-1]["id"], "seq": page[-1].get("seq")} if page else None
        if replace:
            cache.replace(page, tip=tip)
        elif checkpointed:
            cache.seen = None
            cache.write(page, tip=tip)
        else:
            cache.write((base or []) + page, tip=tip)
        checkpointed = True
    return checkpoint


def _pages_in_order(filters: dict, checkpoint=None) -> list[dict]:
    events: list[dict] = []
    last = None
    count = 0
    while True:
        page = _list_page(filters)
        for e in page:
            # seq is the relay's append order; a listing in any other order
            # would fold chats and presence wrongly and, mirrored, keep them so.
            seq = e.get("seq")
            if not isinstance(seq, int) or (last is not None and seq <= last):
                raise LogstreamError(_UNORDERED)
            last = seq
        events.extend(page)
        count += 1
        done = len(page) < PAGE
        if checkpoint is not None:
            checkpoint(events, count, done)
        if done:
            return events
        filters["since_event_id"] = page[-1]["id"]


def _file_stamp(path: Path) -> tuple | None:
    """What identifies a mirror file as the one a reader read: its inode,
    write time and size. Every write lands by rename, on a new inode."""
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_ino, info.st_mtime_ns, info.st_size


class _EventsCache:
    """This host's mirror of one filter set's matching events, on disk.

    Every command and long-running loop lists through it; only a caller's
    own cursor reads the relay without it. The logstream is append-only and
    its events immutable, so a listing is the cached events plus whatever
    arrived since the cached tip, and since_event_id cannot skip an event
    however late a peer syncs it in. The relay refuses a cursor it does not
    know, so a reset palace fails the delta loudly and the mirror is rebuilt
    rather than read stale.
    """

    def __init__(self, filters: dict) -> None:
        self.key = json.dumps([MCP_URL, sorted(filters.items())])
        digest = hashlib.sha256(self.key.encode()).hexdigest()[:40]
        self.path = _state_path(f"events-cache-{digest}.json")
        self.seen: tuple | None = None  # the (stamp, tip) this process read, if any
        # Presence alone is retention-bounded: the roster folds nothing
        # older than its horizon, so the mirror keeps a little past that
        # and drops the rest. Chat history is permanent and stays whole.
        self.keep_from = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 2 * PRESENCE_TTL_S)
        ) if filters.get("room") == ROOM_PRESENCE and "type" not in filters else None
    def read(self) -> list[dict]:
        return self.read_doc()["events"] if self.read_doc() else []

    def read_doc(self) -> dict | None:
        self.seen = None
        try:
            with open(self.path) as source:
                # The stamp is taken on the file actually read, never beside
                # it: a write that still finds it has raced nobody.
                info = os.fstat(source.fileno())
                doc = json.loads(source.read())
        except (OSError, ValueError):
            return None
        if not isinstance(doc, dict) or doc.get("key") != self.key or not isinstance(doc.get("events"), list):
            return None
        tip = doc.get("tip")
        if isinstance(tip, str):
            # Old mirrors stored a bare id: its event, if still retained,
            # names the sequence; a tip older than every retained row keeps
            # the oldest row's sequence, which only under-fetches nothing.
            seq = next((e.get("seq") for e in reversed(doc["events"]) if e.get("id") == tip), None)
            if seq is None and doc["events"]:
                seq = doc["events"][0].get("seq")
            doc["tip"] = {"id": tip, "seq": seq}
        elif not isinstance(tip, dict):
            doc["tip"] = {"id": doc["events"][-1]["id"] if doc["events"] else None,
                          "seq": doc["events"][-1].get("seq") if doc["events"] else None}
        self.seen = ((info.st_ino, info.st_mtime_ns, info.st_size), doc["tip"])
        return doc

    # Both writes go through the lock. write merges what is on disk now:
    # two processes listing at once each fetch their own delta, and the
    # merge keeps every fetched event whichever of them writes last.
    # Events are deduplicated by id and keep append order.
    def write(self, events: list[dict], tip: str | None = None) -> None:
        def fold(current: list[dict]) -> list[dict]:
            seen = {e.get("id") for e in current}
            kept = current + [e for e in events if e.get("id") not in seen]
            if self.keep_from is not None:
                kept = [e for e in kept if str(e.get("created_at") or "") >= self.keep_from]
            return kept

        def merge_tip(doc: dict | None):
            # The tip merges by the relay's append sequence, never by the
            # event id's timestamp: a peer's late replication appends older
            # timestamps after newer local events, and the relay resolves
            # since_event_id by row, not by clock.
            stored = (doc or {}).get("tip") or {}
            seq_of = lambda t: t.get("seq") if isinstance(t, dict) and isinstance(t.get("seq"), int) else -1
            return tip if seq_of(tip) >= seq_of(stored) else stored

        # The events are already the union of what this process read and the
        # delta it fetched, so an unraced write folds nothing more in.
        self._store(fold, merge_tip, self.seen)

    # replace is the rebuild after the relay refused the cached cursor:
    # the palace holds nothing the mirror remembers, so merging would
    # resurrect events that palace no longer has.
    def replace(self, events: list[dict], tip: str | None = None) -> None:
        if self.keep_from is not None:
            events = [e for e in events if str(e.get("created_at") or "") >= self.keep_from]
        self._store(lambda current: list(events), lambda doc: tip, False)

    def _store(self, fold, tip_of=lambda doc: None, read=None) -> None:
        """`read` is the (stamp, tip) this process read before it fetched its
        delta, False for a write that replaces the mirror, None when nothing
        was read. While the mirror still carries that stamp no other writer
        has landed since the read, so the events already hold the union and
        the mirror is not parsed a second time; otherwise what is on disk
        now is folded in first."""
        lock_path = self.path.with_suffix(".lock")
        try:
            with open(lock_path, "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                try:
                    if read is False:
                        doc = None
                    elif read is not None and read[0] == _file_stamp(self.path):
                        doc = {"tip": read[1]}  # nobody has written since the read: what was read is on disk
                    else:
                        doc = self.read_doc()
                    merged = fold((doc or {}).get("events") or [])
                    tip = tip_of(doc)
                    if tip is None:
                        tip = {"id": merged[-1]["id"], "seq": merged[-1].get("seq")} if merged else (doc or {}).get("tip")
                    temporary = self.path.with_suffix(".tmp")
                    temporary.write_text(json.dumps({"key": self.key, "tip": tip, "events": merged}))
                    temporary.chmod(0o600)
                    temporary.replace(self.path)
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)
        except OSError:
            pass  # the cache is an accelerator; a listing never fails over it

# ── Derived presence state ──────────────────────────────────────────────────
# Placement memory is forever — a handle's host is remembered from the first
# host that vouched for it, however long ago — while the room itself only
# needs the roster's horizon. Rather than re-folding every presence event
# ever written on every cold command, the client retains, per handle and
# host, the earliest and the latest verifiable-shaped row (and per host the
# earliest and latest courier scan), and derives placement from them fresh
# each serve under the keys that exist then. A vouch is a fact about the
# keys room: rows are re-judged when keys arrive, never frozen at fold
# time, and a signature-shaped forgery simply never judges true. Because
# retention keeps the earliest row per host, arbitrary replay order and
# concurrent writers merge to the same state as one ordered whole fold.


def _cursor_refused(exc: LogstreamError) -> bool:
    """Only the relay's own refusal of this cursor means a reset palace;
    downtime or a broken endpoint is never that."""
    message = str(exc)
    return "since_event_id" in message and "not found" in message


def _retained_row(event: dict, fields: dict) -> dict | None:
    """One presence row with everything its re-judgment needs: the writer
    (a copied row under a foreign writer is a claim, never a vouch), the
    signature shape, and the signed envelope."""
    meta = metadata_of(event)
    at = fields.get("at")
    return {
        "seq": event.get("seq"),
        "writer": event.get("from_agent") or "",
        "host": str(fields.get("host") or ""),
        "kind": event["type"],
        "fields": {k: v for k, v in fields.items()},
        "sig": meta.get("sig") if isinstance(meta.get("sig"), str) else "",
        "signed_shape": (isinstance(fields.get("host"), str) and fields["host"]
                         and isinstance(meta.get("sig"), str)
                         and isinstance(at, (int, float)) and not isinstance(at, bool)
                         and isinstance(fields.get("nonce"), str)),
        "agents": ([a for a in fields.get("agents") if isinstance(a, dict)]
                   if event["type"] == "courier.scan" and isinstance(fields.get("agents"), list) else None),
    }


def _fold_presence(maps: dict, triples: list[tuple[dict, dict, bool]]) -> None:
    """Retain rows verbatim; judgment and pruning happen at serve. Rows are
    kept per named handle (and per writer, for claims), and courier scans
    per host, so whatever keys arrive the whole fold's outcome stays
    reachable from what is retained."""
    for event, fields, _vouched in triples:
        seq = event.get("seq")
        if not isinstance(seq, int):
            continue
        row = _retained_row(event, fields)
        if row is None:
            continue
        if event["type"] == "courier.scan":
            scans = maps["scans"].setdefault(row["host"], {})
            scans[str(seq)] = row
            continue
        named = fields.get("handle")
        if isinstance(named, str) and named:
            maps["rows"].setdefault(named, {})[str(seq)] = row
        who = event.get("from_agent")
        if isinstance(who, str) and who and who != named:
            maps["rows"].setdefault(who, {})[str(seq)] = row


def _judge_row(row: dict, keys_of: dict) -> bool | None:
    """True, false, or None when the host's key is not verifiable here and
    the verdict can still change. Eligibility is the original fold's: the
    writer must be the identity the signature covers, and the signature
    shape must hold; only then does the key judge it."""
    if not row["signed_shape"]:
        return False
    signed_for = f"courier@{row['host']}" if row["kind"] == "courier.scan" else row["fields"].get("handle")
    if not row["writer"] or row["writer"] != signed_for:
        return False
    host = row["host"]
    if host not in keys_of:
        try:
            keys_of[host] = verify_keys_of(host)
        except LogstreamError:
            keys_of[host] = []
    if not keys_of[host]:
        return None  # no verifiable key here (yet): the verdict can change
    envelope = {"kind": row["kind"], **row["fields"]}
    return host_vouches(host, row["sig"], envelope, keys_of[host])


def _derive_newer(map_, key, value, rank) -> None:
    current = map_.get(key)
    if current is None or rank >= current[1]:
        map_[key] = (value, rank)


def _judge_row_chunk(rows: list[dict], keys_of: dict) -> None:
    for row in rows:
        row["verdict"] = _judge_row(row, keys_of)


def _judge_rows(maps: dict, trusted: bool = False) -> list[tuple[int, dict]]:
    """All retained rows in relay order with their verdicts set: True, False,
    or None when no verifiable key for the host exists here yet. A False
    verdict is not permanent — pins are added over time and a host may hold
    several — so only True rows are ever pruning candidates.

    `trusted` says the stored verdicts were judged under the keys and pins
    this process would judge with now. A True verdict is final under them,
    so only the other rows are judged again; otherwise every row is."""
    keys_of: dict[str, list[bytes]] = {}
    ordered: list[tuple[int, dict]] = []
    for host, scans in maps["scans"].items():
        for _seq, row in scans.items():
            ordered.append((row["seq"], row))
    for _handle, rows in maps["rows"].items():
        for _seq, row in rows.items():
            ordered.append((row["seq"], row))
    ordered.sort(key=lambda item: item[0])
    pending = [row for _seq, row in ordered if not trusted or row.get("verdict") is not True]
    for row in pending:
        if not row["signed_shape"]:
            continue
        signed_for = f"courier@{row['host']}" if row["kind"] == "courier.scan" else row["fields"].get("handle")
        host = row["host"]
        if not row["writer"] or row["writer"] != signed_for or host in keys_of:
            continue
        try:
            keys_of[host] = verify_keys_of(host)
        except LogstreamError:
            keys_of[host] = []
    chunks = [pending[start:start + 32] for start in range(0, len(pending), 32)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, max(1, len(chunks)))) as executor:
        list(executor.map(functools.partial(_judge_row_chunk, keys_of=keys_of), chunks))
    return ordered


def _derive_presence(maps: dict, trusted: bool = False) -> dict:
    """Placement from the retained rows under the keys that exist now, in
    relay order — the same result as folding the whole room at this
    moment."""
    out = {"hosts": {}, "auth": {}, "projects": {}, "sessions": {},
           "names": {}, "harness": {}, "session_handle": {}, "session_harness_handle": {}}
    ordered = _judge_rows(maps, trusted)

    def remember_project(handle: str, host: str, at: float, metadata: dict) -> None:
        if out["auth"].get(handle, ("", 0))[0] != host:
            return
        scope = _project_scope(metadata.get("project_id"), metadata.get("project_name"))
        session = metadata.get("deck_session")
        session_key = f"{host}\x1f{session}" if isinstance(session, str) and session_label_file(session) else None
        if session_key is not None:
            _derive_newer(out["sessions"], session_key, scope, at)
        _derive_newer(out["projects"], handle, (scope, session_key), at)
        if scope is not None:
            _derive_newer(out["names"], scope["project_id"], scope, at)

    for seq, row in ordered:
        verdict = row["verdict"]
        if row["kind"] == "courier.scan":
            if verdict is not True:
                continue
            fields = dict(row["fields"])
            fields["agents"] = row["agents"] or []
            for agent in _scan_agents(fields, True):
                handle = agent.get("handle")
                if isinstance(handle, str) and handle:
                    out["hosts"][handle] = agent.get("host")
                    current = out["auth"].get(handle)
                    if current is None or seq < current[1]:
                        out["auth"][handle] = (agent.get("host") or row["host"], seq)
                    remember_project(handle, row["host"], fields.get("at", 0), agent)
            continue
        named = row["fields"].get("handle")
        if isinstance(named, str) and named:
            out["hosts"][named] = row["host"]
        who = row["writer"]
        if who and who != named:
            out["hosts"][who] = row["host"]
        if not (isinstance(named, str) and named):
            continue
        session = row["fields"].get("deck_session")
        if isinstance(session, str) and session:
            _derive_newer(out["session_handle"], session, named, seq)
            harness = row["fields"].get("harness")
            if isinstance(harness, str) and harness:
                _derive_newer(out["session_harness_handle"], (session, harness), named, seq)
        if verdict is True:
            current = out["auth"].get(named)
            if current is None or seq < current[1]:
                out["auth"][named] = (row["host"], seq)
            if row["fields"].get("harness"):
                _derive_newer(out["harness"], named, row["fields"]["harness"], seq)
            remember_project(named, row["host"], row["fields"].get("at", 0), row["fields"])

    _prune_retention(maps, ordered)
    return {
        "hosts": out["hosts"],
        "auth": out["auth"],
        "harness": {k: v[0] for k, v in out["harness"].items()},
        "session_handle": {k: v[0] for k, v in out["session_handle"].items()},
        "session_harness_handle": {k: v[0] for k, v in out["session_harness_handle"].items()},
        "names": {k: v[0] for k, v in out["names"].items()},
        "projects": {k: (v[0][0], v[0][1], v[1]) for k, v in out["projects"].items()},
        "sessions": dict(out["sessions"]),
    }


def _prune_retention(maps: dict, ordered: list[tuple[int, dict]]) -> None:
    """Keep exactly what any future fold could still read.

    A row whose verdict is not True keeps its whole body: no verifiable key
    for its host exists here yet, or it failed against the keys that do,
    and pins are added over time — a host may hold several — so its
    verdict can still change either way. A row without a signature is the
    exception: nothing can vouch for it later, so its False is as final as
    a True. A settled row is kept only where it wins some exported map's
    fold, and each map ranks its own way:

    - claims (hosts) and session naming: the newest row of any verdict by
      relay sequence, per handle and per session value;
    - ownership (auth): the earliest True row per handle;
    - harness: the newest True row that names one, by sequence;
    - placement (projects, sessions, names): the newest True row by signed
      moment, per handle-and-host — the derive gates placement on the
      first-vouch owner's host, so each host's winner is kept and a late
      pin that changes ownership finds its rows whole;
    - scans: the newest per host by sequence, and per agent the earliest
      True vouch plus the newest by sequence and by signed moment.

    Winners are registered in the bucket the row actually lives in — its
    handle's, its writer's, or its scan host's — so a row kept for one
    map's sake is never deleted for living under another map's key.
    """
    rows_keep: dict[str, set[str]] = {}
    scans_keep: dict[str, set[str]] = {}

    def win_row(handle: str, row: dict) -> None:
        if isinstance(handle, str) and handle:
            rows_keep.setdefault(handle, set()).add(str(row["seq"]))

    def win_scan(host: str, row: dict) -> None:
        if isinstance(host, str) and host:
            scans_keep.setdefault(host, set()).add(str(row["seq"]))

    latest_claim: dict[str, dict] = {}
    latest_session_name: dict[str, tuple[dict, str]] = {}
    latest_session_harness_name: dict[tuple, tuple[dict, str]] = {}
    earliest_vouch: dict[str, dict] = {}
    latest_harness: dict[str, dict] = {}
    latest_placement: dict[tuple, dict] = {}  # (handle, host) -> row, by moment
    latest_session_placement: dict[tuple, dict] = {}  # (handle, host, session) -> row, by moment
    latest_name: dict[tuple, dict] = {}       # (project, handle, host) -> row
    latest_scan_host: dict[str, dict] = {}
    agent_first: dict[tuple, dict] = {}
    agent_newest_seq: dict[tuple, dict] = {}
    agent_newest_at: dict[tuple, dict] = {}

    def rank_of(row: dict) -> float:
        at = row["fields"].get("at")
        return at if isinstance(at, (int, float)) and not isinstance(at, bool) else float(row["seq"])

    for seq, row in ordered:
        if row["kind"] == "courier.scan":
            if row["host"] not in latest_scan_host or seq >= latest_scan_host[row["host"]]["seq"]:
                latest_scan_host[row["host"]] = row
            if row["verdict"] is not True:
                continue
            fields = dict(row["fields"])
            fields["agents"] = row["agents"] or []
            at = rank_of(row)
            for agent in _scan_agents(fields, True):
                handle = agent.get("handle")
                if not (isinstance(handle, str) and handle):
                    continue
                key = (row["host"], handle)
                if key not in agent_first:
                    agent_first[key] = row
                if key not in agent_newest_seq or seq >= agent_newest_seq[key]["seq"]:
                    agent_newest_seq[key] = row
                if key not in agent_newest_at or at >= rank_of(agent_newest_at[key]):
                    agent_newest_at[key] = row
                # The derive folds each vouched agent as a claim, a possible
                # first vouch, and placement metadata of its own.
                if handle not in latest_claim or seq >= latest_claim[handle]["seq"]:
                    latest_claim[handle] = row
                if handle not in earliest_vouch:
                    earliest_vouch[handle] = row
                hkey = (handle, row["host"])
                if hkey not in latest_placement or at >= rank_of(latest_placement[hkey]):
                    latest_placement[hkey] = row
                scope = _project_scope(agent.get("project_id"), agent.get("project_name"))
                if scope is not None:
                    nkey = (scope["project_id"], handle, row["host"])
                    if nkey not in latest_name or at >= rank_of(latest_name[nkey]):
                        latest_name[nkey] = row
                session = agent.get("deck_session")
                if isinstance(session, str) and session:
                    skey = (handle, row["host"], session)
                    if skey not in latest_session_placement or at >= rank_of(latest_session_placement[skey]):
                        latest_session_placement[skey] = row
            continue
        named = row["fields"].get("handle")
        for key in (named, row["writer"]):
            if isinstance(key, str) and key:
                if key not in latest_claim or seq >= latest_claim[key]["seq"]:
                    latest_claim[key] = row
        session = row["fields"].get("deck_session")
        if isinstance(named, str) and named and isinstance(session, str) and session:
            if session not in latest_session_name or seq >= latest_session_name[session][0]["seq"]:
                latest_session_name[session] = (row, named)
            harness = row["fields"].get("harness")
            if isinstance(harness, str) and harness:
                key = (session, harness)
                if key not in latest_session_harness_name or seq >= latest_session_harness_name[key][0]["seq"]:
                    latest_session_harness_name[key] = (row, named)
        if row["verdict"] is not True or not (isinstance(named, str) and named):
            continue
        if named not in earliest_vouch:
            earliest_vouch[named] = row
        if row["fields"].get("harness"):
            if named not in latest_harness or seq >= latest_harness[named]["seq"]:
                latest_harness[named] = row
        at = rank_of(row)
        key = (named, row["host"])
        if key not in latest_placement or at >= rank_of(latest_placement[key]):
            latest_placement[key] = row
        if isinstance(session, str) and session:
            skey = (named, row["host"], session)
            if skey not in latest_session_placement or at >= rank_of(latest_session_placement[skey]):
                latest_session_placement[skey] = row
        scope = _project_scope(row["fields"].get("project_id"), row["fields"].get("project_name"))
        if scope is not None:
            nkey = (scope["project_id"], named, row["host"])
            if nkey not in latest_name or at >= rank_of(latest_name[nkey]):
                latest_name[nkey] = row

    # Winner tables built; registration follows. A vouched scan agent
    # folded into a table registers in its scan bucket, an ordinary row in
    # its handle's and writer's.

    def register(row: dict, *handles: str) -> None:
        # A winner lives in exactly one bucket: its scan host's when it came
        # from a scan agent, its handle's and writer's otherwise. Registering
        # in the wrong bucket would delete the row it was kept for.
        if row["kind"] == "courier.scan":
            win_scan(row["host"], row)
            return
        for handle in handles:
            win_row(handle, row)
        win_row(row["writer"], row)

    for handle, row in latest_claim.items():
        register(row, handle)
    for (row, handle) in latest_session_name.values():
        register(row, handle)
    for (row, handle) in latest_session_harness_name.values():
        register(row, handle)
    for handle, row in earliest_vouch.items():
        register(row, handle)
    for handle, row in latest_harness.items():
        register(row, handle)
    for (handle, _host), row in latest_placement.items():
        register(row, handle)
    for (handle, _host, _session), row in latest_session_placement.items():
        register(row, handle)
    for (_project, handle, _host), row in latest_name.items():
        register(row, handle)
    for host, row in latest_scan_host.items():
        win_scan(host, row)
    for table in (agent_first, agent_newest_seq, agent_newest_at):
        for (_host, _handle), row in table.items():
            win_scan(row["host"], row)

    def settled(row: dict) -> bool:
        # A True row, or one with no signature to judge: `_judge_row`
        # answers False for that before it asks any key, so no pin added
        # later can change its verdict. Both are kept only where they win.
        verdict = row.get("verdict")
        return verdict is True or (verdict is False and not row.get("signed_shape"))

    for handle, rows in maps["rows"].items():
        keep = rows_keep.get(handle, set())
        maps["rows"][handle] = {s: row for s, row in rows.items() if not settled(row) or s in keep}
    for host, scans in maps["scans"].items():
        keep = scans_keep.get(host, set())
        maps["scans"][host] = {s: row for s, row in scans.items() if not settled(row) or s in keep}


def _retained_rows(maps: dict) -> int:
    return sum(len(rows) for rows in maps["rows"].values()) + sum(len(scans) for scans in maps["scans"].values())


# Stored verdicts are trusted only under the state they were judged in.
# The number rises when judging itself changes. The local inputs a verdict
# depends on are the pin file, this host's key, and the host's own name: a
# row naming this host is judged with the local key and no pin, the same
# row naming another host only through a pin, so a renamed host must judge
# again. A key announced on the relay is a row, judged when it arrives.
_PRESENCE_JUDGE_VERSION = 1


def _key_file_stamp(path: Path) -> list | None:
    """A list, so the stamp equals its own JSON round trip."""
    try:
        info = path.stat()
    except OSError:
        return None
    return [info.st_mtime_ns, info.st_size]


def _judge_stamp() -> list:
    return [_PRESENCE_JUDGE_VERSION, socket.gethostname(), _key_file_stamp(_key_path(TRUST_NAME)), _key_file_stamp(host_key_path())]


@_verify_timed("presence_state_refresh")
def _presence_state_refresh(path: Path | None = None) -> dict:
    """The derived placement, current to the relay's tip. One delta pass per
    one-shot command: within a snapshot the derivation is served, and the
    hosts cache's own brief TTL bounds the readers that follow."""
    if _PRESENCE_STATE_MEMO["derived"] is not None and _EVENTS_SNAPSHOT is not None:
        return _PRESENCE_STATE_MEMO["derived"]
    base = {"room": ROOM_PRESENCE, "stream": STREAM, "limit": PAGE}
    path = path or _state_path("presence-state.json")
    doc = _presence_state_read(path)
    maps: dict | None = None
    stamp = _judge_stamp()
    trusted = doc is not None and doc.get("judged") == stamp
    if doc is not None:
        maps, tip = doc["maps"], doc.get("tip") or {}
        if isinstance(tip.get("id"), str) and tip["id"]:
            try:
                delta = _paged_events(dict(base), since=tip["id"])
                if not delta:
                    # Recheck trust even at the same tip. There are no new
                    # rows to union with concurrent writers.
                    retained = _retained_rows(maps)
                    derived = _derive_presence(maps, trusted)
                    if not trusted or _retained_rows(maps) != retained or (doc.get("source_checkpoint") is None and _checkpoint_many(
                            [_checkpoint_scope(ROOM_PRESENCE, tip.get("id"))]) is not None):
                        # Every row was just judged under a trust state the
                        # file does not name, or an older retention left
                        # settled rows on disk: either way every command
                        # would pay again. Write the state once.
                        derived = _presence_state_store(
                            path, maps, tip, judged=stamp, source_digest=doc.get("source_digest"),
                            source_checkpoints=doc.get("source_checkpoints"), source_count=doc.get("source_count", 0)) or derived
                    _PRESENCE_STATE_MEMO.update(derived=derived, at=time.perf_counter())
                    return derived
                _fold_presence(maps, _presence_triples(delta, verify=False))
                maps["tip"] = {"id": delta[-1]["id"], "seq": delta[-1].get("seq")}
            except LogstreamError as exc:
                if not _cursor_refused(exc):
                    raise
                maps = None
        else:
            maps = None
    if maps is None:
        maps = {"rows": {}, "scans": {}}
        events = _paged_events(dict(base))
        source_digest, source_checkpoints, source_count = _indexed_advance(events)
        triples = _presence_triples(events, verify=False)
        _fold_presence(maps, triples)
        tip = {"id": events[-1]["id"], "seq": events[-1].get("seq")} if events else {}
        derived = _presence_state_store(path, maps, tip, replace=True, source_digest=source_digest,
                                        source_checkpoints=source_checkpoints, source_count=source_count)
        _PRESENCE_STATE_MEMO.update(derived=derived, at=time.perf_counter())
        return derived
    source_digest, source_checkpoints, source_count = _indexed_advance(
        delta, doc.get("source_digest"), doc.get("source_count", 0), doc.get("source_checkpoints"))
    derived = _presence_state_store(path, maps, maps.get("tip") or tip, judged=stamp if trusted else None,
                                    source_digest=source_digest, source_checkpoints=source_checkpoints, source_count=source_count)
    _PRESENCE_STATE_MEMO.update(derived=derived, at=time.perf_counter())
    return derived


def _presence_state_read(path) -> dict | None:
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("url") != MCP_URL or not isinstance(doc.get("maps"), dict):
        return None
    if set(doc["maps"]) - {"rows", "scans"} or not {"rows", "scans"} <= set(doc["maps"]):
        return None
    if doc.get("schema") != 5:
        return None  # an older retention format: rebuild whole
    if not isinstance(doc.get("tip"), dict) or not isinstance(doc.get("source_digest"), str) \
            or not isinstance(doc.get("source_checkpoints"), list) or not isinstance(doc.get("source_count"), int) \
            or (doc.get("source_checkpoint") is not None and not isinstance(doc.get("source_checkpoint"), dict)):
        return None
    return doc


def _presence_state_store(path, maps: dict, tip: dict, replace: bool = False, judged: list | None = None,
                          source_digest: str | None = None, source_checkpoints: list[dict] | None = None,
                          source_count: int = 0) -> dict:
    """Persist the state under the lock. Concurrent writers union first —
    rows are immutable and keyed by relay sequence — and the union is then
    judged and pruned before it is written, so the disk state stays bounded
    however many writers race. Return the placement computed while pruning
    the union so verification runs once per refresh.

    A True verdict is judged again only when the trust state it was judged
    in is not the current one. The file names that state, and `judged`
    names it for the caller's rows: under the current one, a stored or a
    caller's True verdict stands and only the other rows are judged."""
    lock_path = path.with_suffix(".lock")
    merged = derived = None
    try:
        with open(lock_path, "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                stamp = _judge_stamp()  # taken under the lock, and the one written
                doc = None if replace else _presence_state_read(path)
                settled = doc is not None and doc.get("judged") == stamp
                caller = judged is not None and judged == stamp
                if doc is not None:
                    merged = doc["maps"]
                    if not settled:
                        for section in ("rows", "scans"):
                            for entries in merged[section].values():
                                for row in entries.values():
                                    row.pop("verdict", None)  # judged under another trust state
                    for section in ("rows", "scans"):
                        for key, entries in maps.get(section, {}).items():
                            target = merged[section].setdefault(key, {})
                            for seq, row in entries.items():
                                if caller:
                                    target[seq] = row  # the caller judged it under the current state
                                elif seq not in target:
                                    # The caller's verdict was judged under some other
                                    # state, or by nobody this process can vouch for.
                                    target[seq] = {k: v for k, v in row.items() if k != "verdict"}
                    stored = doc.get("tip") or {}
                    if isinstance(stored.get("seq"), int) and isinstance(tip.get("seq"), int) and stored["seq"] > tip["seq"]:
                        tip = stored
                        source_digest = doc.get("source_digest")
                        source_checkpoints = doc.get("source_checkpoints")
                        source_count = doc.get("source_count", 0)
                else:
                    merged = {k: v for k, v in maps.items() if k != "tip"}
                derived = _derive_presence(merged, settled or caller)
                persisted = {k: v for k, v in merged.items() if k != "tip"}
                source_checkpoint = doc.get("source_checkpoint") if doc is not None and (doc.get("tip") or {}) == tip else None
                if source_checkpoint is None:
                    source_checkpoint = _build_checkpoint(ROOM_PRESENCE, tip.get("id"), source_digest)
                temporary = path.with_suffix(".tmp")
                temporary.write_text(json.dumps({"url": MCP_URL, "schema": 5, "judged": stamp, "tip": tip, "maps": persisted,
                                                 "source_digest": source_digest, "source_checkpoints": source_checkpoints or [],
                                                 "source_count": source_count, "source_checkpoint": source_checkpoint}))
                temporary.chmod(0o600)
                temporary.replace(path)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
    except OSError:
        # An ordinary placement can run uncached. A staged writer cannot
        # commit a new placement under the previous file's tip.
        if path != _state_path("presence-state.json"):
            raise
    return derived if derived is not None else _derive_presence(merged if merged is not None else maps)


def relay_tip() -> str | None:
    """The newest row of the stream, any room: one row, read without a fold."""
    rows = _rpc("mempalace_event_list", {"stream": STREAM, "limit": 1}).get("events") or []
    return rows[0]["id"] if rows else None


def wait_events(timeout_ms: int, **filters) -> list[dict]:
    filters.setdefault("stream", STREAM)
    filters["timeout_ms"] = min(int(timeout_ms), WAIT_MAX_MS)
    return _rpc("mempalace_event_wait", filters, timeout=filters["timeout_ms"] / 1000 + 15).get("events") or []


def ack(e: dict, status: str = "applied", body: str = "") -> None:
    _rpc("mempalace_event_ack", {"event_id": e["id"], "from_agent": me(), "status": status, "body": ack_payload(e["id"], me(), status, note=body, scope=scope_of(e))})


def scope_of(e: dict) -> dict:
    """An event's authenticated identity, as every replica names it: its
    chat, the key that sealed it and its box's id; for recorded plaintext
    history, the chat and the relay id. A copy of a box under another
    relay id has the same scope, and a box under the same id in another
    chat or from another key does not."""
    enc = metadata_of(e).get("enc")
    enc = enc if isinstance(enc, dict) else {}  # a malformed envelope names nothing; the event is scoped by its relay id
    sealed_by, eid = enc.get("from"), enc.get("eid")
    return {"chat": e.get("correlation_id") or "", "sealed_by": sealed_by if isinstance(sealed_by, str) else None, "key": eid if isinstance(eid, str) and eid else e["id"]}


def scope_key(scope) -> tuple | None:
    if not isinstance(scope, dict):
        return None
    chat, sealed_by, key = scope.get("chat"), scope.get("sealed_by"), scope.get("key")
    if not (isinstance(chat, str) and isinstance(key, str) and (sealed_by is None or isinstance(sealed_by, str))):
        return None
    return (chat, sealed_by, key)


def scope_str(scope: dict | None) -> str:
    """The scope as one string, the key a courier files a delivery under,
    so a delivery is one delivery whichever relay row represents its box."""
    scope = scope or {}
    return f"{scope.get('chat') or ''}|{scope.get('sealed_by') or ''}|{scope.get('key') or ''}"


def scope_index(events) -> dict[tuple, str]:
    """scope -> the relay id this replica kept for it, over verified events."""
    return {(e.get("correlation_id") or "", e.get("sealed_by"), e["key"]): e["id"] for e in events if e.get("type") in CHAT_TYPES and "key" in e}


ACK_VERSION = 1


def ack_payload(ack_of: str, writer: str, status: str, recipient: str | None = None, note: str = "", scope: dict | None = None) -> str:
    """An acknowledgement's body: what it says, and this host's signature
    binding that to the event it acknowledges, by its authenticated key
    as well as the relay id it was read under, its writer and its status.
    Readers and couriers verify the signature before trusting the receipt.
    A replica that kept another copy of the same box still knows which
    event was acknowledged."""
    host = socket.gethostname()
    fields = {"kind": "event.ack", "ack_of": ack_of, "from": writer, "status": status, "host": host, "recipient": recipient, "note": note, "scope": scope}
    return json.dumps({"v": ACK_VERSION, "host": host, "recipient": recipient, "note": note, "scope": scope, "sig": sign_fields(fields)}, sort_keys=True)


def ack_target(a: dict, index: dict[tuple, str] | None = None) -> str:
    """The relay id, in this replica, of the event an acknowledgement is
    for: the one this replica kept for the signed scope. An
    acknowledgement whose scope this replica has not verified names
    nothing, and one that carries no scope names nothing either."""
    if a.get("id") in legacy_ack_ids():
        target = metadata_of(a).get("ack_of") or ""
        return target if index and (a.get("correlation_id") or "", None, target) in index else ""
    payload = _ack_fields(a) or {}
    scope = scope_key(payload.get("scope"))
    if scope is None or not index:
        return ""
    return index.get(scope, "")


def _ack_scope(a: dict) -> tuple | None:
    if a.get("id") in legacy_ack_ids():
        target = metadata_of(a).get("ack_of") or ""
        return (a.get("correlation_id") or "", None, target) if target else None
    return scope_key((_ack_fields(a) or {}).get("scope"))


def _ack_fields(a: dict) -> dict | None:
    body = a.get("body")
    if not isinstance(body, str) or not body.startswith("{"):
        return None
    try:
        payload = json.loads(body)
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("v") != ACK_VERSION:
        return None
    return payload


def ack_note(a: dict) -> str:
    """What an acknowledgement says, for a reader."""
    payload = _ack_fields(a)
    note = payload.get("note") if payload else a.get("body")
    return note if isinstance(note, str) else ""


def ack_vouched(a: dict, handle_host: dict[str, str] | None = None) -> bool:
    """Whether an acknowledgement is the word of the host its writer is on
    and within that host's authority: a courier's host is in its name and
    must be the named recipient's host; a handle's host is the one the
    chat's keys bound it to or the one its own host vouched for in
    presence; the signature must be that host's."""
    if a.get("id") in legacy_ack_ids():
        return True  # recorded with the history it acknowledges
    payload = _ack_fields(a)
    if payload is None:
        return False
    writer = a.get("from_agent") or ""
    if writer.startswith("courier@"):
        host = writer[len("courier@"):]
        # A courier speaks for deliveries on its own host only: the
        # recipient it names must live there, by the chat's binding or by
        # the recipient's own host's word. A pinned host's courier cannot
        # declare another host's agent served.
        recipient = payload.get("recipient")
        if not isinstance(recipient, str) or not recipient:
            return False
        placed = (handle_host or {}).get(recipient) or authenticated_hosts(handles={recipient}).get(recipient)
        if placed != host:
            return False
    elif writer == me():
        host = socket.gethostname()
    else:
        host = (handle_host or {}).get(writer) or authenticated_hosts(handles={writer}).get(writer)
    if not host or payload.get("host") != host:
        return False
    fields = {"kind": "event.ack", "ack_of": metadata_of(a).get("ack_of"), "from": writer, "status": a.get("status"), "host": host, "recipient": payload.get("recipient"), "note": payload.get("note"), "scope": payload.get("scope")}
    return host_vouches(host, payload.get("sig"), fields)


def verified_acks(events: list[dict], bindings: dict[str, dict[str, str]] | None = None) -> list[dict]:
    """The acknowledgements among `events` that a host's key vouches for.
    `bindings` is chat id -> handle -> host from verified_chats; without
    it the chats are folded here."""
    acks = [a for a in events if a["type"] == "event.ack"]
    if not acks:
        return []
    if bindings is None:
        bindings = verified_chats()[2]
    return [a for a in acks if ack_vouched(a, bindings.get(a.get("correlation_id") or ""))]


def metadata_of(event: dict) -> dict:
    raw = event.get("metadata")
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


# ── Local state ─────────────────────────────────────────────────────────────


def _state_path(name: str) -> Path:
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    return STATE_DIR / name


def read_state(name: str) -> dict:
    path = _state_path(name)
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def write_state(name: str, value: dict) -> None:
    path = _state_path(name)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2))
    temporary.chmod(0o600)
    temporary.replace(path)


def session_label_file(session: str) -> str | None:
    if not isinstance(session, str) or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", session):
        return None
    return f"session-label-{session}.json"


def session_label(session: str) -> str:
    filename = session_label_file(session)
    if filename is None:
        return ""
    value = read_state(filename)
    name = value.get("display_name", "") if isinstance(value, dict) else ""
    return name if isinstance(name, str) and len(name.encode("utf-8")) <= 100 else ""


def _valid_project_id(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value) is not None


def _valid_project_name(value) -> bool:
    return isinstance(value, str) and bool(value)


def session_project(session: str) -> dict | None:
    """The committed Deck project registered beside a session's label: its id
    and the name the project carried when Deck committed the registration.
    None when the record is missing, partial, or invalid — a session without
    usable metadata has no project scope, whatever directory it runs in."""
    filename = session_label_file(session)
    if filename is None:
        return None
    value = read_state(filename)
    if not isinstance(value, dict):
        return None
    project_id, name = value.get("project_id"), value.get("project_name")
    if not _valid_project_id(project_id) or not _valid_project_name(name):
        return None
    return {"project_id": project_id, "project_name": name}


def local_session_scope(session: str, env_project_id: str = "") -> dict | None:
    """Read the session's registered project and check the launch ID agrees."""
    record = session_project(session)
    if record is None:
        return None
    if env_project_id and env_project_id != record["project_id"]:
        return None  # the environment and the committed record disagree
    return record


def current_project_scope() -> dict | None:
    """This session's committed Deck project: the default for discovery and
    new contact, independent of the cwd. None refuses rather than guesses."""
    return local_session_scope(os.environ.get("NOISEDECK_SESSION_ID", ""), os.environ.get("NOISEDECK_PROJECT_ID", ""))


def cmd_session_label(args) -> None:
    """Register Deck-owned display metadata locally, without announcing presence."""
    filename = session_label_file(args.session)
    if filename is None:
        raise SystemExit("a2a: session must be a canonical Deck UUID")
    if len(args.name.encode("utf-8")) > 100:
        raise SystemExit("a2a: display name exceeds 100 bytes")
    project_id = args.project_id
    project_name = args.project_name
    if (project_id is None) != (project_name is None):
        raise SystemExit("a2a: --project-id and --project-name arrive together")
    record = {"display_name": args.name}
    if project_id is not None:
        if not _valid_project_id(project_id):
            raise SystemExit("a2a: project id is not a Deck project id")
        if not _valid_project_name(project_name):
            raise SystemExit("a2a: project name is empty")
        record["project_id"] = project_id
        record["project_name"] = project_name
    else:
        # A caller that predates project metadata re-registers the label
        # alone; the scope an earlier registration committed stands.
        previous = read_state(filename)
        if isinstance(previous, dict) and _valid_project_id(previous.get("project_id")) and _valid_project_name(previous.get("project_name")):
            record["project_id"] = previous["project_id"]
            record["project_name"] = previous["project_name"]
    write_state(filename, record)


# ── Identity ────────────────────────────────────────────────────────────────


def _ancestry() -> list[tuple[int, str]]:
    chain = []
    pid = os.getpid()
    while pid > 1:
        try:
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
            ppid = int(re.search(r"PPid:\s+(\d+)", Path(f"/proc/{pid}/status").read_text()).group(1))
        except (OSError, AttributeError, ValueError):
            break
        chain.append((pid, comm))
        pid = ppid
    return chain


def harness_of_pid(pid: int) -> str | None:
    try:
        comm = Path(f"/proc/{pid}/comm").read_text().strip()
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except OSError:
        return None
    if comm in HARNESS_COMMS:
        return HARNESS_COMMS[comm]
    for arg in argv[:3]:
        name = os.path.basename(arg.decode(errors="replace"))
        if name in HARNESS_COMMS:
            return HARNESS_COMMS[name]
    return None


@functools.lru_cache(maxsize=1)
def harness_process() -> tuple[int, str] | None:
    """The nearest ancestor that is a known harness, stable within one process."""
    for pid, _ in _ancestry():
        harness = harness_of_pid(pid)
        if harness:
            return pid, harness
    return None


def session_key() -> str:
    """Stable key for this harness session, used to file its identity."""
    for name in ("A2A_SESSION", "NOISEDECK_SESSION_ID", "CLAUDE_SESSION_ID"):
        if os.environ.get(name):
            return re.sub(r"[^A-Za-z0-9_-]", "", os.environ[name])
    found = harness_process()
    if found:
        pid, _ = found
        try:
            start = Path(f"/proc/{pid}/stat").read_text().split()[21]
        except (OSError, IndexError):
            start = "0"
        return f"pid{pid}-{start}"
    return "shell"


def default_handle() -> str:
    """<harness>-<tag>, computed identically here and by the courier's pane scan.

    The tag is the first four characters of the Deck session id when there is
    one, else the harness pid: both are visible from inside the session and
    from the outside, so an agent that never ran a hook still has the same
    name in `a2a who` as in `a2a whoami`.
    """
    found = harness_process()
    harness = found[1] if found else "agent"
    return f"{harness}-{handle_tag(os.environ.get('NOISEDECK_SESSION_ID', ''), found[0] if found else os.getpid())}"


def handle_tag(deck_session: str, pid: int) -> str:
    return deck_session[:4].lower() if deck_session else str(pid)


# The name this session chose, kept for as long as its identity file says
# the same thing: a fold asks who is reading for every event it judges. The
# file's stamp is what is checked on each call; another process may name this
# session while a follower runs, and only a changed file is read again.
_NAMED_HANDLE: dict = {"session": None, "stamp": None, "handle": None}


def me() -> str:
    if os.environ.get("A2A_HANDLE"):
        return os.environ["A2A_HANDLE"].strip()
    session = session_key()
    try:
        info = (STATE_DIR / f"identity-{session}.json").stat()
        stamp = (info.st_ino, info.st_mtime_ns, info.st_size)
    except OSError:
        stamp = None
    if _NAMED_HANDLE["session"] != session or _NAMED_HANDLE["stamp"] != stamp:
        identity = read_state(f"identity-{session}.json")
        # The default is never persisted: it is recomputed the same way by the
        # courier's pane scan, so the two can never drift apart.
        _NAMED_HANDLE.update(session=session, stamp=stamp, handle=identity.get("handle") or default_handle())
    return _NAMED_HANDLE["handle"]


def set_handle(handle: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", handle):
        raise SystemExit("handle: letters, digits, '.', '_', '-' only, max 64")
    write_state(f"identity-{session_key()}.json", {"handle": handle})


# ── Presence ────────────────────────────────────────────────────────────────


def tmux_sockets() -> list[str]:
    """An explicit A2A_TMUX_SOCKETS list replaces the defaults, so a test
    or a user can point the courier at one server and nowhere else."""
    explicit = [s for s in os.environ.get("A2A_TMUX_SOCKETS", "").split(os.pathsep) if s]
    return explicit or list(DEFAULT_TMUX_SOCKETS)


def _pane_for(pid: int) -> dict:
    """Locate the tmux pane whose process tree contains pid.

    Deck strips TMUX from harness environments, so the pane is found from
    the outside: every known socket, every pane, match pane_pid against the
    ancestry of the harness process.
    """
    ancestors = {p for p, _ in _ancestry()} | {pid}
    sockets = tmux_sockets()
    tmux_env = os.environ.get("TMUX", "")
    if tmux_env and not os.environ.get("A2A_TMUX_SOCKETS"):
        sockets.insert(0, tmux_env.split(",")[0])
    for socket_path in sockets:
        if not os.path.exists(socket_path):
            continue
        try:
            output = subprocess.run(
                ["tmux", "-S", socket_path, "list-panes", "-a", "-F", "#{pane_id} #{pane_pid} #{session_name}"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in output.splitlines():
            parts = line.split(" ", 2)
            if len(parts) == 3 and parts[1].isdigit() and int(parts[1]) in ancestors:
                return {"socket": socket_path, "pane": parts[0], "session": parts[2]}
    return {}


def presence_metadata(harness: str | None = None, native_session: str | None = None, cwd: str | None = None, owner: dict | None = None, inbox_socket: str | None = None) -> dict:
    if owner is not None:
        fields = ("handle", "harness", "host", "pid", "project", "project_id", "project_name", "deck_session", "display_name", "pane")
        return {**{key: owner[key] for key in fields}, "native_session": native_session or ""}
    found = harness_process()
    pid = found[0] if found else os.getpid()
    scope = current_project_scope()
    return {
        "handle": me(),
        "harness": harness or (found[1] if found else "unknown"),
        "host": socket.gethostname(),
        "pid": pid,
        "project": scope["project_name"] if scope else "",
        "project_id": scope["project_id"] if scope else "",
        "project_name": scope["project_name"] if scope else "",
        "native_session": native_session or "",
        # Claude Code exports its inbox socket to every hook's environment;
        # without it the courier cannot reach an idle Claude session at all.
        "inbox_socket": inbox_socket or "",
        "deck_session": os.environ.get("NOISEDECK_SESSION_ID", ""),
        "display_name": session_label(os.environ.get("NOISEDECK_SESSION_ID", "")),
        "pane": _pane_for(pid),
    }


def signed_presence(kind: str, metadata: dict) -> dict:
    """The metadata with this host's signature over it and the event
    kind, so a reader can tell the host's own word from a claim."""
    fields = {k: v for k, v in metadata.items() if k not in ("sig", "at", "nonce")}
    # The moment and a nonce are signed too, so a copy of an older
    # announcement replayed under a new relay event is older, not newer.
    fields["at"] = time.time()
    fields["nonce"] = secrets.token_hex(8)
    out = dict(fields)
    out["sig"] = sign_fields({"kind": kind, **fields})
    return out


def announce(state: str, **extra) -> dict:
    """state: online | busy | idle | offline."""
    kind = f"agent.{state}"
    metadata = presence_metadata(**extra)
    return append(kind, ROOM_PRESENCE, to="*", from_agent=metadata["handle"], status={"offline": "superseded"}.get(state, "ready"), metadata=signed_presence(kind, metadata))


def _seconds_between(earlier: str | None, later: str | None) -> int:
    try:
        a = calendar.timegm(time.strptime(earlier or "", "%Y-%m-%dT%H:%M:%SZ"))
        b = calendar.timegm(time.strptime(later or "", "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return 0
    return int(b - a)


def _age(event: dict) -> int:
    try:
        seen = calendar.timegm(time.strptime(event["created_at"], "%Y-%m-%dT%H:%M:%SZ"))
    except (KeyError, ValueError):
        return 10**9
    return int(time.time() - seen)


def presence_events(newer_than: str | None = None, **filters) -> list[tuple[dict, dict, bool]]:
    """Presence, oldest first, as (event, fields without the signature,
    vouched): vouched when the host the fields name signed them with its
    own key, this host's or one pinned here, and the event's writer is
    the identity the signature covers: the signed handle for an agent's
    presence, the host's courier for a scan; and the fields carry the
    signed moment they were written. Signed fields copied under another
    writer's name are a claim like any other. Every consumer of
    presence reads through this, so a claim anyone can write never
    supplies a host, a pane, a socket or a native session to anything
    that acts. Rows relayed before `newer_than` are dropped unjudged."""
    events = list_events(room=ROOM_PRESENCE, **filters)
    if newer_than is not None:
        events = [e for e in events if str(e.get("created_at") or "") >= newer_than]
    return _presence_triples(events)


def _presence_triples(events: list[dict], verify: bool = True) -> list[tuple[dict, dict, bool]]:
    out = []
    keys_of: dict[str, list[bytes]] = {}
    for event in events:
        meta = metadata_of(event)
        fields = {k: v for k, v in meta.items() if k != "sig"}
        host = fields.get("host")
        vouched = False
        writer = event.get("from_agent") or ""
        signed_for = f"courier@{host}" if event["type"] == "courier.scan" else fields.get("handle")
        if verify and isinstance(host, str) and host and isinstance(meta.get("sig"), str) and writer and writer == signed_for and isinstance(fields.get("at"), (int, float)) and not isinstance(fields.get("at"), bool) and isinstance(fields.get("nonce"), str):
            if host not in keys_of:
                keys_of[host] = verify_keys_of(host)
            vouched = host_vouches(host, meta["sig"], {"kind": event["type"], **fields}, keys_of[host])
        out.append((event, fields, vouched))
    return out


def _scan_agents(fields: dict, vouched: bool) -> list[dict]:
    """The agents a courier scan names, each on the scan's own host."""
    host = fields.get("host")
    agents = fields.get("agents")
    if not isinstance(host, str) or not host or not isinstance(agents, list):
        return []  # a malformed scan from anyone names nobody and stops nothing
    return [a for a in agents if isinstance(a, dict) and isinstance(a.get("handle"), str) and a.get("handle") and isinstance(a.get("host"), str) and (a["host"] == host if vouched else a["host"])]


def roster(max_age_s: int = PRESENCE_TTL_S) -> dict[str, dict]:
    """Who is reachable: the latest courier scan per host, refined by each
    agent's own presence events (state, native session). Newest wins
    among the rows a host's key vouched for. A claim nobody vouched for
    is listed as `unverified`, with its host and nothing else: no pane,
    socket or native session, so no courier can act on it, and it never
    replaces a vouched row for the same handle."""
    # Vouched presence and claims are collected apart, so a claim written
    # after a host's genuine presence neither replaces nor hides it.
    latest: dict[str, tuple[dict, dict]] = {}
    scans: dict[str, tuple[dict, dict]] = {}
    claimed: dict[str, tuple[dict, dict]] = {}
    claimed_scans: list[tuple[dict, dict]] = []
    horizon = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - max_age_s))
    now = time.time()
    placed = authenticated_hosts()
    seen_signed: set[tuple[str, float, str]] = set()

    def first_copy(key: str, fields: dict) -> bool:
        # A signed announcement is one event: its moment and nonce name
        # it, and a copy under another relay id is not a second one.
        identity = (key, fields["at"], fields["nonce"])
        if identity in seen_signed:
            return False
        seen_signed.add(identity)
        return True

    def newer(current, fields):
        # Newest by the signed moment, never by relay order: an older
        # announcement replayed later stays older. Two distinct
        # announcements in the same moment keep their relay order.
        return current is None or fields["at"] >= current[1]["at"]

    def vouched_age(event, fields):
        return max(_age(event), int(now - fields["at"]))

    # The horizon is a local slice, not a server-side cursor: a
    # since_created_at filter marks the listing caller-driven, which
    # bypasses the disk mirror and re-pages the whole presence room on
    # every roster fold — the single largest read cost in every one-shot
    # command. The room itself is mirrored incrementally, and the rows the
    # fold would skip first are dropped before a signature is judged.
    for event, fields, vouched in presence_events(newer_than=horizon):
        who = event.get("from_agent") or ""
        if event["type"] == "courier.scan":
            if vouched:
                if first_copy("scan:" + fields["host"], fields) and newer(scans.get(fields["host"]), fields):
                    scans[fields["host"]] = (event, fields)
            else:
                claimed_scans.append((event, fields))
        elif vouched:
            # A handle's presence is its own host's word, the first host
            # whose key vouched for it; another pinned host saying where
            # that handle is places nothing.
            handle = fields["handle"]
            if placed.get(handle) == fields["host"] and first_copy(handle, fields) and newer(latest.get(handle), fields):
                latest[handle] = (event, fields)
        elif who:
            claimed[who] = (event, fields)
    result: dict[str, dict] = {}
    scan_at_by_handle: dict[str, float] = {}
    scan_labels: dict[tuple[str, str], tuple[float, str]] = {}
    scan_projects: dict[tuple[str, str], tuple[float, str, str]] = {}
    for scan, fields in scans.values():
        age = vouched_age(scan, fields)
        if age > SCAN_TTL_S:
            continue
        for agent in _scan_agents(fields, True):
            if placed.get(agent["handle"]) != fields["host"]:
                continue  # a scan names the agents on its host, not another host's
            scan_at_by_handle[agent["handle"]] = fields["at"]
            result[agent["handle"]] = dict(agent, state="online", seen=scan["created_at"], age_s=age, via="courier")
            session = agent.get("deck_session")
            if isinstance(session, str) and session and "display_name" in agent:
                scan_labels[(fields["host"], session)] = (fields["at"], agent["display_name"])
            if isinstance(session, str) and session:
                scan_projects[(fields["host"], session)] = (fields["at"], agent.get("project_id") or "", agent.get("project_name") or "")
    for handle, (event, fields) in latest.items():
        age = vouched_age(event, fields)
        if age > max_age_s:
            continue
        if event["type"] == "agent.offline":
            if scan_at_by_handle.get(handle, 0) <= fields["at"]:
                result.pop(handle, None)
            continue
        meta = {k: v for k, v in fields.items() if k not in ("at", "nonce")}
        meta.update(state=event["type"].split(".", 1)[1], seen=event["created_at"], age_s=age, via="hook")
        scanned = result.get(handle, {})
        if scanned and not meta.get("pane") and scanned.get("host") == meta.get("host"):
            meta["pane"] = scanned.get("pane")
        session = meta.get("deck_session")
        label = scan_labels.get((meta.get("host"), session)) if isinstance(session, str) else None
        if label is not None and label[0] > fields["at"]:
            # Older lifecycle hooks must not undo a rename or a cleared name.
            meta["display_name"] = label[1]
        project = scan_projects.get((meta.get("host"), session)) if isinstance(session, str) else None
        if project is not None and project[0] > fields["at"]:
            # A newer scan also refreshes or clears the session's project.
            meta["project_id"], meta["project_name"] = project[1], project[2]
            meta["project"] = project[2] if project[1] and project[2] else ""
        result[handle] = meta
    for scan, fields in claimed_scans:
        if _age(scan) > SCAN_TTL_S:
            continue
        for agent in _scan_agents(fields, False):
            result.setdefault(agent["handle"], {"handle": agent["handle"], "host": agent.get("host"), "harness": agent.get("harness"), "state": "unverified", "seen": scan["created_at"], "age_s": _age(scan), "via": "courier"})
    for handle, (event, fields) in claimed.items():
        if _age(event) > max_age_s or event["type"] == "agent.offline":
            continue
        result.setdefault(handle, {"handle": handle, "host": fields.get("host"), "harness": fields.get("harness"), "state": "unverified", "seen": event["created_at"], "age_s": _age(event), "via": "hook"})
    return result


# ── Project selection ──────────────────────────────────────────────────────
# A convenience guard for new contact, not a project-isolation boundary.


def _project_scope(project_id, project_name) -> dict | None:
    if not _valid_project_id(project_id) or not _valid_project_name(project_name):
        return None
    return {"project_id": project_id, "project_name": project_name}


def remembered_project_placements() -> dict[str, dict]:
    """Each handle's latest signed project, including offline peers."""
    _refresh_hosts(2.0)
    return _HOSTS_CACHE["projects"]


def resolve_project_scope(selector: str | None = None) -> dict:
    current = current_project_scope()
    if selector is None:
        if current is None:
            raise SystemExit("This session has no Deck project information. Use `a2a who --project NAME` for a known project, or ask whoever runs this Deck to update it and restart its backend.")
        return current
    if not selector or selector == "*":
        raise SystemExit("Name one exact project with `--project NAME`, or use its exact project ID.")
    _refresh_hosts(2.0)
    projects = dict(_HOSTS_CACHE["project_names"])
    if current is not None:
        projects[current["project_id"]] = current
    if selector in projects:
        return projects[selector]
    matches = [scope for scope in projects.values() if scope["project_name"] == selector]
    if not matches:
        raise SystemExit("No known project matches that name or ID. Ask whoever runs this Deck for the exact project name or ID.")
    if len(matches) != 1:
        raise SystemExit("That name matches more than one project. Use `--project ID` with the exact project ID.")
    return matches[0]


def scoped_roster(rows: dict, scope: dict) -> dict:
    return {handle: {**row, "project": scope["project_name"], "project_name": scope["project_name"]}
            for handle, row in rows.items()
            if row.get("state") != "unverified"
            and (_project_scope(row.get("project_id"), row.get("project_name")) or {}).get("project_id") == scope["project_id"]}


def require_project_recipients(scope: dict, handles: list[str], rows: dict, force: bool = False) -> None:
    placements = None
    for handle in handles:
        row = rows.get(handle)
        other = None
        if row is not None and row.get("state") != "unverified":
            other = _project_scope(row.get("project_id"), row.get("project_name"))
        elif force or row is not None:
            # Unsigned claims cannot replace the host's remembered placement.
            if placements is None:
                placements = remembered_project_placements()
            other = placements.get(handle)
        if other is None or other["project_id"] != scope["project_id"]:
            raise SystemExit("A recipient is outside the selected project or has no Deck project information. Check `a2a who`, or use `--project NAME` for a known project. Nothing was sent.")


# ── Host keys ───────────────────────────────────────────────────────────────
#
# One Ed25519 key per host: it signs what the host says in the clear
# (presence, acknowledgements), and the X25519 key derived from it seals
# bodies. Every agent on a host shares one Unix user and one provider
# home, so a per-agent key would be bookkeeping, not identity. The public
# half is announced in the relay stream; the two operators read the
# fingerprints to each other once and pin them. Sending to a host with
# no pin, or whose announced key differs from the pin, is refused with the
# reason. There is no flag, environment value or prompt that sends anyway.

HOST_KEY_NAME = "host-key"
HOST_KEY_ALG = "ed25519"
RETIRED_KEY_NAME = "host-key.x25519"  # the pre-sealing key, kept beside the new one after migrate
TRUST_NAME = "trust.json"
CHAT_HOSTS_NAME = "chat-hosts"  # a directory: one immutable record per chat of the two hosts its keys fixed, kept once seen
LEGACY_IDS_NAME = "legacy-ids"
LEGACY_ACKS_NAME = "legacy-acks"  # the acknowledgements of that history, recorded with it: delivered, read and uncertain from before sealing


def _nacl():
    """PyNaCl, or a refusal. The client is otherwise stdlib-only; this is
    the one dependency, and without it sealed chat refuses rather than
    falling back to plaintext."""
    try:
        import nacl.public  # noqa: F401
        import nacl.signing  # noqa: F401
        return nacl
    except ImportError as exc:
        raise SystemExit("a2a: PyNaCl is not installed for this interpreter; key operations and sealed chat refuse (install python3-nacl)") from exc


_KEY_DIRS_MADE: set[str] = set()


def _key_path(name: str) -> Path:
    if str(KEY_DIR) not in _KEY_DIRS_MADE or not KEY_DIR.is_dir():
        KEY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        _KEY_DIRS_MADE.add(str(KEY_DIR))
    return KEY_DIR / name


def host_key_path() -> Path:
    return _key_path(HOST_KEY_NAME)


def fingerprint_of(public_key_bytes: bytes) -> str:
    """Short, readable, and meant to be read aloud: 24 base32 characters in
    groups of four, from the SHA-256 of the raw public key."""
    digest = hashlib.sha256(public_key_bytes).digest()
    text = base64.b32encode(digest[:15]).decode().lower()
    return "-".join(text[i : i + 4] for i in range(0, len(text), 4))


class HostKey:
    """The host's identity: an Ed25519 seed. Its signing key vouches for
    what this host says in the clear, presence and acknowledgements; the
    Curve25519 key derived from it seals bodies. The public key a host
    announces, and the fingerprint people read aloud, are the verify
    key's; the box key follows from it on both sides."""

    def __init__(self, seed: bytes):
        nacl = _nacl()
        self.signing = nacl.signing.SigningKey(seed)
        self.box = self.signing.to_curve25519_private_key()
        self.public = bytes(self.signing.verify_key)
        self.fingerprint = fingerprint_of(self.public)


_BOX_PUBLIC_CACHE: dict[bytes, bytes] = {}


def box_public(verify_key_bytes: bytes) -> bytes:
    """The Curve25519 key a host's announced verify key seals to."""
    found = _BOX_PUBLIC_CACHE.get(verify_key_bytes)
    if found is None:
        found = bytes(_nacl().signing.VerifyKey(verify_key_bytes).to_curve25519_public_key())
        if len(_BOX_PUBLIC_CACHE) > 256:
            _BOX_PUBLIC_CACHE.clear()
        _BOX_PUBLIC_CACHE[verify_key_bytes] = found
    return found

# The box between two keys is the same for every event they exchange, and
# deriving its shared key is the dearest part of opening one: every fold
# opens a whole room, so each pair is derived once per process.
_BOX_CACHE: dict[tuple[str, str], object] = {}


def _sealed_box(mine: "HostKey", peer_fingerprint: str, peer_public: bytes):
    """The box from a peer's key to this host's, derived once per pair.

    `peer_public` is the verify key `peer_fingerprint` names; the pair is
    keyed by the two fingerprints, so a rotated host key derives anew."""
    pair = (mine.fingerprint, peer_fingerprint)
    found = _BOX_CACHE.get(pair)
    if found is None:
        nacl = _nacl()
        found = nacl.public.Box(mine.box, nacl.public.PublicKey(box_public(peer_public)))
        if len(_BOX_CACHE) > 256:
            _BOX_CACHE.clear()
        _BOX_CACHE[pair] = found
    return found


def _canonical(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


def sign_fields(fields: dict) -> str | None:
    """This host's signature over the fields, or None when it has no key
    or no crypto: what it then writes is a claim, and no reader binds
    anything to it."""
    try:
        key = load_host_key()
    except SystemExit:
        return None
    if key is None:
        return None
    return base64.b64encode(key.signing.sign(_canonical(fields)).signature).decode()


def signature_holds(public: bytes, sig, fields: dict) -> bool:
    if not isinstance(sig, str) or not sig or len(sig) > 256:
        return False
    try:
        nacl = _nacl()
    except SystemExit:
        return False
    try:
        nacl.signing.VerifyKey(public).verify(_canonical(fields), base64.b64decode(sig))
        return True
    except Exception:  # noqa: BLE001 - every failure is one answer: not this host's word
        return False


def verify_keys_of(host: str) -> list[bytes]:
    """The keys whose word is `host`'s: this host's own, or every key this
    host has pinned for it. An unpinned host has none, however well it
    signs."""
    if not isinstance(host, str) or not host:
        return []
    if host == socket.gethostname():
        try:
            mine = load_host_key()
        except SystemExit:
            return []
        return [mine.public] if mine else []
    fps = [fp for fp, h in trusted_hosts_by_fingerprint().items() if h == host]
    if not fps:
        return []
    keys = announced_public_keys()
    if any(fp not in keys for fp in fps):
        keys = announced_public_keys(max_age_s=0)
    return [keys[fp] for fp in fps if fp in keys]


def host_vouches(host: str, sig, fields: dict, keys: list[bytes] | None = None) -> bool:
    """Whether `sig` over `fields` is the word of `host`."""
    keys = verify_keys_of(host) if keys is None else keys
    return any(signature_holds(public, sig, fields) for public in keys)


_HOST_KEY_CACHE: dict = {"path": None, "mtime": None, "key": None}


def _read_key_file(path: Path) -> tuple[str, bytes] | None:
    """(format, raw key). The sealing key file is `ed25519 <base64 seed>`;
    a bare base64 line is the pre-sealing X25519 key the keys release
    wrote, which cannot sign and is never reinterpreted as a seed."""
    try:
        text = path.read_text().strip()
    except OSError:
        return None
    alg, _, rest = text.partition(" ")
    if rest and alg == HOST_KEY_ALG:
        return HOST_KEY_ALG, base64.b64decode(rest.strip())
    return "x25519", base64.b64decode(text)


def host_key_format() -> str | None:
    """`ed25519`, `x25519` for a pre-sealing key, or None without a key."""
    found = _read_key_file(host_key_path())
    return found[0] if found else None


def load_host_key() -> HostKey | None:
    """The host's sealing key, or None when there is none: `a2a key init`
    has not run, or the key is the pre-sealing format that `a2a key
    migrate` replaces. Read once per file version: every signature
    checked asks for it."""
    path = host_key_path()
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        return None
    if _HOST_KEY_CACHE["path"] == str(path) and _HOST_KEY_CACHE["mtime"] == mtime:
        return _HOST_KEY_CACHE["key"]
    found = _read_key_file(path)
    key = HostKey(found[1]) if found and found[0] == HOST_KEY_ALG and len(found[1]) == 32 else None
    _HOST_KEY_CACHE.update(path=str(path), mtime=mtime, key=key)
    return key


def require_host_key() -> HostKey:
    key = load_host_key()
    if key is None:
        if host_key_format() == "x25519":
            raise SystemExit(f"a2a: the host key at {host_key_path()} is the pre-sealing X25519 format; run `a2a key migrate` to make the sealing key, then read its new fingerprint to your peers to re-pin")
        raise SystemExit(f"a2a: no host key at {host_key_path()}; run `a2a key init` on this host first")
    return key


def _write_new_host_key(path: Path) -> bytes:
    nacl = _nacl()
    seed = bytes(nacl.signing.SigningKey.generate())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(f"{HOST_KEY_ALG} {base64.b64encode(seed).decode()}\n")
    _HOST_KEY_CACHE.update(path=None)
    return seed


def key_init() -> str:
    nacl = _nacl()
    path = host_key_path()
    if path.exists():
        raise SystemExit(f"a2a: {path} exists; refusing to overwrite a host key (rotation is a new key on a new host name, announced and re-pinned by hand)")
    # The chat events on this host's relay at this moment are its
    # pre-sealing history; their ids are the only plaintext ever readable.
    # The record is taken first and the key written after it, as one step:
    # a relay that does not answer leaves no key, and bootstrap tries
    # again, so no key ever exists whose history was taken later, from a
    # relay whose timestamps nothing authenticates.
    legacy = _key_path(LEGACY_IDS_NAME)
    if not legacy.exists():
        try:
            _record_legacy_ids()
        except LogstreamError as exc:
            raise SystemExit(f"a2a: the relay did not answer, so this host's pre-sealing history could not be recorded and no key was made; run `a2a key init` again once it is up ({exc})")
    seed = _write_new_host_key(path)
    return HostKey(seed).fingerprint


def _record_legacy_ids() -> int:
    """Write legacy-ids: the plaintext chat events on the relay at this
    moment, which is the moment sealing begins here. Raises LogstreamError,
    and writes nothing, when the relay does not answer."""
    events = list_events(room=ROOM_CHAT)
    mine = load_host_key()
    fps = {mine.fingerprint} if mine else set()
    for ev in events:
        enc = metadata_of(ev).get("enc")
        if isinstance(enc, dict) and (isinstance(enc.get("to"), str) and enc["to"] in fps or isinstance(enc.get("from"), str) and enc["from"] in fps):
            # Sealed traffic of this host's exists: a scan now would take
            # timestamps on trust, and a relay's timestamps are not
            # authenticated. The history stays unrecorded; nothing sends
            # from this host until it is, and only a person can decide
            # what this host's pre-sealing history was.
            raise SystemExit("a2a: this host already has sealed chat traffic, so its pre-sealing history cannot be recorded from the relay now; you can record it by hand from a copy taken before sealing, or accept that pre-sealing chats stay unreadable (touch the empty record)")
    # Plaintext history is an event with no envelope at all; anything
    # carrying an envelope, well formed or not, is never recorded as
    # trusted plaintext. The acknowledgements of that history, delivered,
    # read and uncertain, are recorded with it, so the ledger keeps what
    # it knew; nothing unsigned written later is ever taken.
    ids = [ev["id"] for ev in events if ev["type"] in CHAT_TYPES and "enc" not in metadata_of(ev)]
    known = set(ids)
    ack_ids = [ev["id"] for ev in events if ev["type"] == "event.ack" and metadata_of(ev).get("ack_of") in known]
    acks = _key_path(LEGACY_ACKS_NAME)
    tmp = acks.with_suffix(".tmp")
    tmp.write_text("\n".join(ack_ids) + ("\n" if ack_ids else ""))
    os.replace(tmp, acks)
    legacy = _key_path(LEGACY_IDS_NAME)
    tmp = legacy.with_suffix(".tmp")
    tmp.write_text("\n".join(ids) + ("\n" if ids else ""))
    os.replace(tmp, legacy)
    _LEGACY_IDS_CACHE.update(loaded=False)
    return len(ids)


_LEGACY_IDS_CACHE: dict = {"path": None, "ids": frozenset()}


def legacy_ids() -> frozenset:
    path = _key_path(LEGACY_IDS_NAME)
    if _LEGACY_IDS_CACHE["path"] != str(path) or not _LEGACY_IDS_CACHE.get("loaded"):
        ids = frozenset(line.strip() for line in path.read_text().splitlines() if line.strip()) if path.exists() else frozenset()
        acks_path = _key_path(LEGACY_ACKS_NAME)
        acks = frozenset(line.strip() for line in acks_path.read_text().splitlines() if line.strip()) if acks_path.exists() else frozenset()
        _LEGACY_IDS_CACHE.update(path=str(path), ids=ids, acks=acks, loaded=True)
    return _LEGACY_IDS_CACHE["ids"]


def legacy_ack_ids() -> frozenset:
    """The acknowledgements recorded with the pre-sealing history: the only
    unsigned ones that ever count."""
    legacy_ids()
    return _LEGACY_IDS_CACHE.get("acks") or frozenset()


def key_migrate() -> dict:
    """Bring a host from the keys release to sealing, idempotently.

    That release wrote an X25519 host-key, announced it, and had peers pin
    it, before any body was sealed. Such a key cannot sign, so it is
    retired beside a new Ed25519 key, whose fingerprint is different: the
    new key is announced, and the peers who pinned the old one see
    `changed` until they re-pin by hand, which is the same call they made
    the first time. Nothing sealed is lost, because nothing was sealed to
    the old key. The pre-sealing history record is taken as key init
    would have, and an existing record is kept."""
    out = {"migrated": False, "announced": False, "fingerprint": None, "recorded": 0}
    path = host_key_path()
    found = _read_key_file(path)
    if found is None:
        raise SystemExit(f"a2a: no host key at {path}; run `a2a key init` on this host first")
    if found[0] == "x25519":
        # The history is recorded before the key is replaced, so a relay
        # that fails at any step leaves a state the next run resumes from:
        # no record and the old key, or the record and the new key not yet
        # announced. Nothing is ever left as a new key without its record.
        if not _key_path(LEGACY_IDS_NAME).exists():
            out["recorded"] = _record_legacy_ids()
        retired = _key_path(RETIRED_KEY_NAME)
        if not retired.exists():
            os.replace(path, retired)
        _write_new_host_key(path)
        out["migrated"] = True
    key = require_host_key()
    out["fingerprint"] = key.fingerprint
    if _key_path(RETIRED_KEY_NAME).exists() and (announced_keys().get(socket.gethostname()) or {}).get("fingerprint") != key.fingerprint:
        # The retired key was announced; the new one takes its place on the
        # relay so peers see a changed key, not a missing one.
        announce_key()
        out["announced"] = True
    legacy = _key_path(LEGACY_IDS_NAME)
    if legacy.exists():
        out["recorded"] = len(legacy_ids())
    else:
        # A sealing key is made with its record in one step, so a key
        # without one is a record that was removed. It is not taken again
        # from the relay, whose timestamps nothing authenticates: a person
        # supplies it from a copy made before sealing, or accepts none.
        raise SystemExit("a2a: this host has a sealing key but no pre-sealing history record; it cannot be taken from the relay now. Restore it with `a2a key history --from <copy of legacy-ids>` or accept that pre-sealing chats stay unreadable with `a2a key history --none`")
    return out


def key_history(source: Path | None) -> int:
    """Write the history record by hand: from a copy, or empty."""
    legacy = _key_path(LEGACY_IDS_NAME)
    if legacy.exists():
        raise SystemExit(f"a2a: {legacy} exists; the history record is never replaced")
    ids = [line.strip() for line in source.read_text().splitlines() if line.strip()] if source else []
    tmp = legacy.with_suffix(".tmp")
    tmp.write_text("\n".join(ids) + ("\n" if ids else ""))
    os.replace(tmp, legacy)
    _LEGACY_IDS_CACHE.update(loaded=False)
    return len(ids)


def require_history_recorded() -> None:
    """Nothing seals from this host until its pre-sealing history record
    exists: the record can only be taken before sealed traffic, so a host
    that sealed first could never record its history safely."""
    if not _key_path(LEGACY_IDS_NAME).exists():
        raise SystemExit("a2a: this host's pre-sealing chat history is not recorded yet; run `a2a key migrate` once the relay answers (bootstrap does this before any chat). Nothing was sent")


def my_fingerprint() -> str:
    return require_host_key().fingerprint


_TRUST_CACHE: dict = {"path": None, "mtime": None, "trust": {}}


def _read_trust_file() -> dict:
    """The pins, re-read only when the file changes: every box opened asks."""
    path = _key_path(TRUST_NAME)
    try:
        mtime = path.stat().st_mtime_ns if path.exists() else None
    except OSError:
        mtime = None
    if _TRUST_CACHE["path"] == str(path) and _TRUST_CACHE["mtime"] == mtime:
        return _TRUST_CACHE["trust"]
    try:
        trust = json.loads(path.read_text()) if path.exists() else {}
    except ValueError:
        trust = {}
    _TRUST_CACHE.update(path=str(path), mtime=mtime, trust=trust)
    return trust


def read_trust() -> dict[str, str]:
    """host -> pinned fingerprint."""
    hosts = _read_trust_file().get("hosts") or {}
    return {h: f for h, f in hosts.items() if isinstance(h, str) and isinstance(f, str)}


def pin_host(host: str, fingerprint: str) -> None:
    """Pin a host's current fingerprint. Earlier pins stay on record, so a
    body sealed with a key this host once trusted still opens after the
    other host rotated; a key that was never pinned never speaks."""
    trust = _read_trust_file()
    hosts = dict(trust.get("hosts") or {})
    hosts[host] = fingerprint
    trust["hosts"] = hosts
    history = dict(trust.get("history") or {})
    known = list(history.get(host) or [])
    if fingerprint not in known:
        known.append(fingerprint)
    history[host] = known
    trust["history"] = history
    path = _key_path(TRUST_NAME)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(trust, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    _HOSTS_CACHE.update(at=0.0)


def trusted_hosts_by_fingerprint() -> dict[str, str]:
    """fingerprint -> host, for every fingerprint this host has ever pinned."""
    trust = _read_trust_file()
    out: dict[str, str] = {}
    for host, fps in (trust.get("history") or {}).items():
        for fp in fps or []:
            out[fp] = host
    for host, fp in (trust.get("hosts") or {}).items():
        out[fp] = host
    return out


def announce_key() -> dict:
    key = require_host_key()
    event = append(
        "key.announce", ROOM_KEYS, to="*", status="ready",
        metadata={"host": socket.gethostname(), "alg": HOST_KEY_ALG, "fingerprint": key.fingerprint, "public_key": base64.b64encode(key.public).decode()},
    )
    _PUBLIC_KEYS_CACHE.update(at=0.0)
    _HOSTS_CACHE.update(at=0.0)
    return event


def announced_keys() -> dict[str, dict]:
    """host -> the newest key.announce for it, as {fingerprint, public_key}.
    An announce whose fingerprint does not match its public key is ignored:
    the fingerprint is what a person pinned, and it must be the key's own."""
    latest: dict[str, dict] = {}
    for event in list_events(room=ROOM_KEYS, type="key.announce"):
        meta = metadata_of(event)
        host, fp, pub = meta.get("host"), meta.get("fingerprint"), meta.get("public_key")
        raw = _announced_key(fp, pub, meta.get("alg"))
        if not (isinstance(host, str) and host and raw):
            continue
        latest[host] = {"fingerprint": fp, "public_key": pub, "announced_at": event.get("created_at")}
    return latest


def host_key_status(host: str, announced: dict[str, dict] | None = None, trust: dict[str, str] | None = None) -> dict:
    """pinned | changed | unpinned | unannounced | self, with the facts."""
    if host == socket.gethostname():
        return {"status": "self", "fingerprint": None, "public_key": None}
    announced = announced_keys() if announced is None else announced
    trust = read_trust() if trust is None else trust
    seen = announced.get(host)
    pinned = trust.get(host)
    if not seen:
        return {"status": "unannounced", "fingerprint": None, "public_key": None, "pinned": pinned}
    if not pinned:
        return {"status": "unpinned", "fingerprint": seen["fingerprint"], "public_key": seen["public_key"]}
    if pinned != seen["fingerprint"]:
        return {"status": "changed", "fingerprint": seen["fingerprint"], "public_key": seen["public_key"], "pinned": pinned}
    return {"status": "pinned", "fingerprint": seen["fingerprint"], "public_key": seen["public_key"]}


_HOSTS_CACHE: dict = {"at": 0.0, "key": None, "hosts": {}, "auth": {}, "projects": {}, "project_names": {}}


def _refresh_hosts(max_age_s: float) -> None:
    """Host ownership and project placement read the derived presence
    state, kept incrementally by replaying only new events. Cached
    briefly, per host and key directory: a fold opens every box, and
    each box asks."""
    key = (str(KEY_DIR), socket.gethostname())
    if _HOSTS_CACHE["at"] and _HOSTS_CACHE["key"] == key and time.perf_counter() - _HOSTS_CACHE["at"] < max_age_s:
        return
    derived = _presence_state_refresh()
    hosts = dict(derived["hosts"])
    auth = {handle: host for handle, (host, _seq) in derived["auth"].items()}
    placements = {}
    for handle, (scope, session_key, at) in derived["projects"].items():
        latest = derived["sessions"].get(session_key) if session_key else None
        if latest is not None and latest[1] > at:
            # The scan's default handle and a renamed handle share a session.
            scope = latest[0]
        if scope is not None:
            placements[handle] = scope
    # Aged from the end of the pass: one that outlasts max_age_s would be
    # stale before its first reader, and every reader would repeat it.
    _HOSTS_CACHE.update(at=time.perf_counter(), key=key, hosts=hosts, auth=auth,
                        projects=placements,
                        project_names=dict(derived["names"]))


_PRESENCE_SCOPED_SNAPSHOT: dict = {}


def _chat_presence_handles(events: list[dict]) -> set[str]:
    handles = set()
    for event in events:
        if event.get("type") not in CHAT_TYPES:
            continue
        writer = event.get("from_agent")
        if isinstance(writer, str) and writer:
            handles.add(writer)
        meta = metadata_of(event)
        for key in ("member", "to_agent"):
            value = meta.get(key) if key == "member" else event.get("to_agent")
            if isinstance(value, str) and value and value != "*" and value != event.get("correlation_id"):
                handles.add(value)
        members = meta.get("members")
        if isinstance(members, list):
            handles.update(member for member in members if isinstance(member, str) and member and member != "*")
    return handles


def _presence_scoped(handles: set[str]) -> dict:
    """Presence evidence for named participants only, plus every courier scan."""
    if not handles:
        return _derive_presence({"rows": {}, "scans": {}})
    identity = json.dumps([MCP_URL, STREAM, sorted(handles)], separators=(",", ":"))
    path = _state_path(f"presence-scoped-{hashlib.sha256(identity.encode()).hexdigest()[:40]}.json")
    if _EVENTS_SNAPSHOT is not None and path in _PRESENCE_SCOPED_SNAPSHOT:
        return _PRESENCE_SCOPED_SNAPSHOT[path]

    def read(**filters):
        filters.setdefault("stream", STREAM)
        filters["limit"] = PAGE
        return _paged_events(filters)

    events = []
    for handle in sorted(handles):
        try:
            rows = read(room=ROOM_PRESENCE, writer=handle)
        except LogstreamError as exc:
            if exc.code != -32602 or "writer" not in str(exc):
                raise
            events = read(room=ROOM_PRESENCE)
            break
        events.extend(event for event in rows if event.get("from_agent") == handle)
    else:
        events.extend(read(room=ROOM_PRESENCE, type="courier.scan"))
    relevant = [event for event in events if event.get("from_agent") in handles or event.get("type") == "courier.scan"]
    unique = {event["id"]: event for event in relevant}
    ordered = sorted(unique.values(), key=lambda event: event.get("seq") or 0)
    digest = hashlib.sha256(json.dumps(ordered, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    local_epoch = _verification_epoch()
    local_epoch.pop(CHAT_HOSTS_NAME, None)
    epoch_data = {"local": local_epoch}
    if any(metadata_of(event).get("host") != socket.gethostname() for event in ordered):
        epoch_data["announced"] = announced_keys()
    epoch = json.dumps(epoch_data, sort_keys=True)
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        doc = None
    if isinstance(doc, dict) and doc.get("identity") == identity and doc.get("epoch") == epoch and doc.get("digest") == digest and isinstance(doc.get("auth"), dict) and isinstance(doc.get("harness"), dict):
        derived = _derive_presence({"rows": {}, "scans": {}})
        derived.update(auth={handle: tuple(value) for handle, value in doc["auth"].items()}, harness=doc["harness"])
        _PRESENCE_SCOPED_SNAPSHOT[path] = derived
        return derived
    maps = {"rows": {}, "scans": {}}
    _fold_presence(maps, _presence_triples(ordered, verify=False))
    derived = _derive_presence(maps)
    try:
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps({"identity": identity, "epoch": epoch, "digest": digest, "auth": derived["auth"], "harness": derived["harness"]}))
        temporary.chmod(0o600)
        temporary.replace(path)
    except OSError:
        pass
    _PRESENCE_SCOPED_SNAPSHOT[path] = derived
    return derived


def last_known_hosts(max_age_s: float = 2.0) -> dict[str, str]:
    """handle -> the host its newest presence event claims, of any state,
    however old. A claim: anyone with relay access writes presence. It
    places nobody; it only says which host's key to ask for."""
    _refresh_hosts(max_age_s)
    return _HOSTS_CACHE["hosts"]


def authenticated_hosts(max_age_s: float = 2.0, handles: set[str] | None = None) -> dict[str, str]:
    """handle -> the host whose own key first vouched for it: presence
    signed by this host's key, or by a key pinned here for the host it
    names. The first host to vouch for a handle keeps it, so a pinned host
    cannot later speak in the name of another host's agent; the same
    handle chosen on two hosts belongs to the one that announced first,
    and the other renames. Going offline does not forget where an agent
    lives; a peer no pinned host has vouched for has no host here."""
    if handles is not None and _PRESENCE_STATE_MEMO["derived"] is None and not _state_path("presence-state.json").exists():
        derived = _presence_scoped(handles)
        return {handle: host for handle, (host, _seq) in derived["auth"].items()}
    _refresh_hosts(max_age_s)
    return _HOSTS_CACHE["auth"]


def require_pinned_hosts(handles, known: dict[str, dict] | None = None, binding=None) -> dict[str, dict]:
    """Refuse unless every named agent's host is this host or a pinned one.
    Returns host -> key status for the callers that seal; a pass is always
    followed by a sealed body, never a plaintext one.

    For a chat that exists, `binding` is what its keys established: the two
    hosts it is sealed between and the host each handle spoke from. Those
    decide where a body is sealed to. A first contact is placed by signed
    presence, the word of the handle's own host, and a bare claim decides
    nothing but which host's key status the refusal names. A placement
    that contradicts the binding is refused, so a reply can never be
    sealed to a host the chat does not include."""
    known = known or {}
    announced = announced_keys()
    trust = read_trust()
    result: dict[str, dict] = {}
    chat_hosts, handle_hosts = binding if binding else (None, {})
    my_host = socket.gethostname()
    vouched = authenticated_hosts()
    claimed = last_known_hosts()
    looked_fresh = False
    for handle in handles:
        if handle == me():
            continue
        host = handle_hosts.get(handle)
        if host is None and chat_hosts is not None:
            # The chat's hosts are fixed; a handle that has not spoken yet is
            # on the other one, or this one for a local chat.
            others = chat_hosts - {my_host}
            host = next(iter(others)) if len(others) == 1 else my_host
        unvouched = None
        if not host:
            # A first contact: the handle's host is what its host's key
            # vouched for. A bare claim only says which host's key status
            # to report, so the refusal names the pin that is missing.
            host = vouched.get(handle)
            if not host and not looked_fresh:
                # A peer that appeared moments ago must not be refused
                # behind the brief placement cache: look once, fresh,
                # before saying a host was never seen.
                looked_fresh = True
                _refresh_hosts(0.0)
                vouched = authenticated_hosts(0.0)
                claimed = last_known_hosts(0.0)
                host = vouched.get(handle)
            if not host:
                unvouched = (known.get(handle) or {}).get("host") or claimed.get(handle)
                host = unvouched
        if chat_hosts is not None and host not in chat_hosts:
            raise SystemExit(f"a2a: {handle} is placed on {host}, which is not one of this chat's hosts ({', '.join(sorted(chat_hosts))}); nothing was sent")
        if not host:
            raise SystemExit(f"a2a: {handle} has no known host (never seen online); a message cannot be sealed to a host that is not known, so nothing was sent")
        st = require_host_pinned(host, handle, announced, trust)
        result[host] = st
        if unvouched:
            raise SystemExit(f"a2a: {handle} claims to be on {host}, but no presence signed by {host}'s key says so; nothing was sent")
    return result


# ── Credential-shaped bodies ────────────────────────────────────────────────
#
# Sealing makes the other host's replica a place where a pasted secret would
# land encrypted but retrievable by that host forever. A body that looks
# like a token, a key, or an environment assignment is refused before it is
# sealed, with the reason. Ordinary prose that mentions a token still sends.

_CREDENTIAL_SHAPES = [
    ("a private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")),  # OpenSSH, PEM, PGP armor alike
    ("an age identity", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}")),
    ("a GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}")),
    ("an Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("an OpenAI-style key", re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_-]{20,}")),
    ("a Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("an AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),  # long-term and temporary key ids alike
    ("a Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")),  # the boundary is the key's own alphabet, hyphen included
    ("a bearer header", re.compile(r"(?i)\bauthorization:\s*bearer\s+\S+")),  # any length: the header is the shape
    ("a JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),  # the payload may be as short as {}
    # Only names that end in a secret word: MAX_TOKEN_COUNT and
    # MY_SECRET_ENABLED are configuration, GITHUB_TOKEN and DB_PASSWORD are not.
    ("an environment assignment of a secret", re.compile(r"(?i)(?<![A-Za-z0-9_])(?:export\s+)?(?:[A-Z][A-Z0-9_]*_)?(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|ACCESS_KEY_ID|SECRET_ACCESS_KEY)\s*=\s*\S+")),  # anywhere in the text, not only at a line's start
    ("a secret assignment", re.compile(r"(?i)\b(?:token|secret|password|passwd|api[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9_\-./+=]{16,}")),
]


def credential_shape(text: str) -> str | None:
    """The first credential shape found in text, or None."""
    for name, pattern in _CREDENTIAL_SHAPES:
        if pattern.search(text or ""):
            return name
    return None


def refuse_credential_shapes(text: str) -> None:
    shape = credential_shape(text)
    if shape:
        raise SystemExit(f"a2a: the message looks like it carries {shape}; a chat body is stored on the other host for as long as they keep it, so secrets never go in one. Nothing was sent")


def require_host_pinned(host: str, label: str, announced: dict[str, dict] | None = None, trust: dict[str, str] | None = None) -> dict:
    """The key status of a host a body is about to be sealed to, or the
    refusal that names what is missing. `label` is what the message calls
    the reason for sealing there: an agent, or the chat itself."""
    st = host_key_status(host, announced, trust)
    if st["status"] == "self":
        require_host_key()
        return st
    if st["status"] == "unannounced":
        raise SystemExit(f"a2a: host {host} ({label}) has announced no key; they run `a2a key init` (or `a2a key migrate`, for a key from before sealing) and `a2a key announce`, then you pin it. Nothing was sent")
    if st["status"] == "unpinned":
        raise SystemExit(f"a2a: host {host} ({label}) is not pinned; read its fingerprint {st['fingerprint']} with whoever runs it and run `a2a key trust {host} {st['fingerprint']}`. Nothing was sent")
    if st["status"] == "changed":
        raise SystemExit(f"a2a: host {host} ({label}) announced a different key ({st['fingerprint']}) than the one pinned ({st['pinned']}); confirm with whoever runs it and re-pin. Nothing was sent")
    # Pinned: what follows is a sealed body, so the crypto must be here.
    _nacl()
    return st


# ── Sealed bodies ───────────────────────────────────────────────────────────
#
# Every chat event's body is a NaCl box from this host's key to the one
# other host in the chat, or to this host's own key when every member is
# local, so there is one code path. The box authenticates the sender host;
# the plaintext carries the chat id, event type, sender and recipient
# handles, and the text, and a reader refuses a box whose contents do not
# match the event that carries it. What stays in the clear: event type, chat
# id, handles, timestamps, lifecycle markers, and the envelope below.

ENVELOPE_VERSION = 1
ENVELOPE_ALG = "nacl-box"
_PUBLIC_KEYS_CACHE: dict = {"at": 0.0, "keys": {}}


def _announced_key(fp, pub, alg=HOST_KEY_ALG) -> bytes | None:
    """The raw key an announce carries, when its fields have the right
    shape, it is a sealing key, and its fingerprint is the key's own; a
    malformed announce from any host is skipped, never raised, so it
    cannot stop a fold. The keys release announced X25519 keys with no
    `alg`; those cannot sign or seal under this scheme and count as no
    announcement, which `a2a key migrate` on that host replaces."""
    if alg != HOST_KEY_ALG:
        return None
    if not (isinstance(fp, str) and isinstance(pub, str) and 0 < len(fp) <= 64 and 0 < len(pub) <= 128):
        return None
    try:
        raw = base64.b64decode(pub, validate=True)
    except (ValueError, TypeError):
        return None
    if len(raw) != 32 or fingerprint_of(raw) != fp:
        return None
    return raw


def announced_public_keys(max_age_s: float = 5.0) -> dict[str, bytes]:
    """fingerprint -> public key for every valid announce ever made, so a
    body sealed to a host's earlier key still opens after that host
    rotated. Which key a host uses now is announced_keys(); which keys have
    existed is this."""
    now = time.perf_counter()
    if now - _PUBLIC_KEYS_CACHE["at"] > max_age_s:
        keys: dict[str, bytes] = {}
        for event in list_events(room=ROOM_KEYS, type="key.announce"):
            meta = metadata_of(event)
            raw = _announced_key(meta.get("fingerprint"), meta.get("public_key"), meta.get("alg"))
            if raw:
                keys[meta["fingerprint"]] = raw
        _PUBLIC_KEYS_CACHE.update(at=now, keys=keys)
    return _PUBLIC_KEYS_CACHE["keys"]


def _public_key_for_fingerprint(fingerprint: str, mine) -> bytes | None:
    if fingerprint == mine.fingerprint:
        return mine.public
    for fresh in (False, True):
        found = announced_public_keys(max_age_s=0 if fresh else 5.0).get(fingerprint)
        if found:
            return found
    return None


# The outer metadata fields the fold and the courier act on. Each is bound
# inside the box, so an edit to the outer copy makes the event unreadable
# before it can route or change a chat's state.
BOUND_FIELDS = ("members", "member", "close", "lifecycle")


FRONTIER_LIMIT = 4096  # a chat whose frontier is wider than this is refused a new event, never one with a dependency dropped


def seal_body(text: str, type_: str, chat_id: str, to_handle: str | None, hosts: dict[str, dict], meta: dict | None = None, after: list[str] | None = None, eid: str | None = None) -> tuple[str, dict]:
    """Seal one event's text for the chat's other host, or for this host.
    `hosts` is require_pinned_hosts' answer: host -> key status. The box
    carries a fresh event id, every outer field the readers act on, the
    moment it was written and `after`, the frontier of the chat as the
    writer had folded it: every event nothing folded yet follows. A
    reader folds this event only once all of them have, so the membership
    the writer saw, every departure included, is the membership it is
    routed against everywhere."""
    nacl = _nacl()
    mine = require_host_key()
    remote = [st for st in hosts.values() if st["status"] != "self"]
    if len({st["fingerprint"] for st in remote}) > 1:
        raise SystemExit("a2a: this chat spans more than two hosts; a body can be sealed to one other host in v1, so nothing was sent")
    if remote:
        peer_public = box_public(base64.b64decode(remote[0]["public_key"]))
        to_fp = remote[0]["fingerprint"]
    else:
        peer_public = bytes(mine.box.public_key)
        to_fp = mine.fingerprint
    if len(after or []) > FRONTIER_LIMIT:
        raise SystemExit(f"a2a: this chat's frontier is {len(after)} events wide, more than a box may name; start a new chat. Nothing was sent")
    box = nacl.public.Box(mine.box, nacl.public.PublicKey(peer_public))
    eid = eid or secrets.token_hex(16)
    my_fp = mine.fingerprint
    # The box's shared key is the same in both directions, so the
    # direction is bound inside it: which key sealed, which key it is for.
    inner = {"v": ENVELOPE_VERSION, "eid": eid, "chat": chat_id, "type": type_, "from": me(), "to": to_handle or chat_id, "text": text, "from_fp": my_fp, "to_fp": to_fp, "at": time.time(), "after": list(after or [])}
    for field in BOUND_FIELDS:
        if meta and field in meta:
            inner[field] = meta[field]
    plaintext = json.dumps(inner, sort_keys=True).encode()
    nonce = secrets.token_bytes(nacl.public.Box.NONCE_SIZE)
    sealed = box.encrypt(plaintext, nonce)
    envelope = {"v": ENVELOPE_VERSION, "alg": ENVELOPE_ALG, "eid": eid, "to": to_fp, "from": my_fp, "nonce": base64.b64encode(nonce).decode()}
    return base64.b64encode(sealed.ciphertext).decode(), envelope


def _envelope(meta: dict) -> tuple[dict | None, str | None]:
    """The envelope with every field checked for shape before any use, or a
    bounded reason. A malformed field in one relay event must not stop the
    fold for every other."""
    enc = meta.get("enc")
    if not isinstance(enc, dict):
        return None, None
    if enc.get("v") != ENVELOPE_VERSION or enc.get("alg") != ENVELOPE_ALG:
        return None, f"unknown envelope {enc.get('alg')!r} v{enc.get('v')!r}"
    for field in ("eid", "to", "from", "nonce"):
        value = enc.get(field)
        if not isinstance(value, str) or not value or len(value) > 256:
            return None, f"envelope field {field} is not a short string"
    return enc, None


def open_event(e: dict) -> tuple[str, str | None, str | None, str | None]:
    """(text, why unreadable, sender host, recipient host); see open_inner."""
    inner, why, sender_host, recipient_host = open_inner(e)
    if why:
        return "", why, None, None
    text = inner.get("text")
    return (text if isinstance(text, str) else ""), None, sender_host, recipient_host


def open_inner(e: dict) -> tuple[dict, str | None, str | None, str | None]:
    """(the box's contents, why unreadable, sender host, recipient host).

    A sealed body opens only with this host's key and a key this host has
    pinned, and the hosts it names come from those keys, never from the
    event: the sender host is the host whose pinned key sealed it (or this
    host, for its own key), the recipient host is the host whose key it was
    sealed to. Plaintext is readable only as recorded pre-sealing history,
    with this host as both ends."""
    meta = metadata_of(e)
    body = e.get("body") or ""
    if not isinstance(body, str):
        return {}, "body is not text", None, None
    enc, why = _envelope(meta)
    if why:
        return "", why, None, None
    if enc is None:
        if e.get("id") in legacy_ids():
            return {"text": body, "at": _epoch(e.get("created_at")), "after": []}, None, socket.gethostname(), socket.gethostname()
        return {}, "plaintext body that is not this host's pre-sealing history; refused", None, None
    try:
        nacl = _nacl()
    except SystemExit:
        return {}, "PyNaCl is not installed here", None, None
    mine = load_host_key()
    if mine is None:
        return {}, "no host key here", None, None
    my_fp = mine.fingerprint
    my_host = socket.gethostname()
    to_fp, from_fp = enc["to"], enc["from"]
    if my_fp not in (to_fp, from_fp):
        return {}, "sealed to another host", None, None
    pinned = trusted_hosts_by_fingerprint()
    sender_host = my_host if from_fp == my_fp else pinned.get(from_fp)
    recipient_host = my_host if to_fp == my_fp else pinned.get(to_fp)
    if sender_host is None:
        return {}, f"the sender's key {from_fp} is not one this host has pinned", None, None
    if recipient_host is None:
        return {}, f"the recipient's key {to_fp} is not one this host has pinned", None, None
    peer_fp = from_fp if to_fp == my_fp else to_fp
    peer_public = _public_key_for_fingerprint(peer_fp, mine)
    if peer_public is None:
        return {}, f"the other host's key {peer_fp} is not announced", None, None
    try:
        box = _sealed_box(mine, peer_fp, peer_public)
        # Only the canonical spelling of the bytes is a box: a copy with
        # its base64 re-spelt is not the same event and not an event.
        ciphertext = base64.b64decode(body, validate=True)
        if base64.b64encode(ciphertext).decode() != body:
            return {}, "the body is not a canonical box", None, None
        plaintext = box.decrypt(ciphertext, base64.b64decode(enc["nonce"], validate=True))
        inner = json.loads(plaintext)
    except Exception:  # noqa: BLE001 - every failure here is one answer: unreadable
        return {}, "the box does not open: tampered, truncated, or not for this key", None, None
    if not isinstance(inner, dict) or inner.get("v") != ENVELOPE_VERSION:
        return {}, "the box holds an unknown version", None, None
    if inner.get("chat") != e.get("correlation_id") or inner.get("type") != e.get("type") or inner.get("from") != e.get("from_agent"):
        return {}, "the box names a different chat, type or sender than the event that carries it", None, None
    if inner.get("to") != (e.get("to_agent") or e.get("correlation_id")):
        return {}, "the box names a different recipient than the event that carries it", None, None
    if inner.get("eid") != enc["eid"]:
        return {}, "the box's event id does not match its envelope", None, None
    if inner.get("from_fp") != from_fp or inner.get("to_fp") != to_fp:
        return {}, "the box's direction does not match its envelope", None, None
    for field in BOUND_FIELDS:
        if inner.get(field) != meta.get(field):
            return {}, f"the box's {field} does not match the event that carries it", None, None
    if not _well_formed_fields(inner):
        return {}, "the box's fields are malformed", None, None
    if not isinstance(inner.get("at"), (int, float)) or isinstance(inner.get("at"), bool):
        return {}, "the box carries no moment", None, None
    after = inner.get("after")
    if not isinstance(after, list) or len(after) > FRONTIER_LIMIT or any(not (isinstance(k, str) and 0 < len(k) <= 128) for k in after):
        return {}, "the box names what it follows badly", None, None
    return inner, None, sender_host, recipient_host


_HANDLE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _well_formed_fields(inner: dict) -> bool:
    """The shape a reader relies on, checked before a box enters the fold:
    a members list of handles, a member handle, short strings for the
    lifecycle markers. A box that passes its key and still carries the
    wrong shapes is reported, never folded."""
    members = inner.get("members")
    if members is not None and not (isinstance(members, list) and len(members) <= 256 and all(isinstance(m, str) and _HANDLE_RE.fullmatch(m) for m in members)):
        return False
    member = inner.get("member")
    if member is not None and not (isinstance(member, str) and _HANDLE_RE.fullmatch(member)):
        return False
    for field in ("close", "lifecycle"):
        value = inner.get(field)
        if value is not None and not (isinstance(value, str) and len(value) <= 64):
            return False
    return True


def _epoch(created_at) -> float:
    try:
        return time.mktime(time.strptime(created_at or "", "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    except ValueError:
        return 0.0


def open_body(e: dict) -> tuple[str, str | None]:
    """(text, None) when the event's body is readable here, else ("",
    reason). See open_event for the rules."""
    text, why, _, _ = open_event(e)
    return text, why


def opened(e: dict) -> dict:
    """A copy of the event with its body opened for a reader that only
    understands plaintext, and `unreadable` set when it could not be."""
    text, why = open_body(e)
    out = dict(e)
    out["body"] = text
    out["scope"] = scope_str(scope_of(e))  # the identity a reader files a delivery under, whichever relay row carries the box
    if why:
        out["unreadable"] = why
    return out


# ── Chats ───────────────────────────────────────────────────────────────────

CHAT_TYPES = ("chat.invite", "chat.accept", "chat.decline", "chat.message", "chat.join", "chat.leave", "chat.close-request", "chat.close-ack", "chat.closed")


def chat_events(chat_id: str | None = None, only: str | None = None) -> list[dict]:
    """The chat events this host can vouch for, oldest first: every sealed
    event verified against its box, plaintext only as pre-sealing history,
    and one event per authenticated id, so a replay of the same box under
    another relay id is not a second event."""
    return verified_chats(chat_id, only=only)[0]


UNREADABLE_LIMIT = 20
REASON_CHARS = 160


def _fold_unreadable(verified: list[dict], events: list[dict], chats: dict[str, dict] | None, observe: bool = True,
                     scope_verified=None) -> list[tuple[str, dict]]:
    accepted = {e["id"] for e in verified}
    scopes = scope_index(verified)
    not_mine = _not_mine(verified, events)
    out = []
    for e in events:
        if e["type"] not in CHAT_TYPES or e["id"] in accepted or not_mine(e) or _hold_expired(e, observe=observe):
            continue
        cid = e.get("correlation_id") or ""
        if chats is not None and cid not in chats:
            # A first invitation this host could not accept names no chat
            # of mine yet; one that claims to address me is still reported,
            # so a damaged or not-yet-verifiable first contact is not a
            # silence. It folds nothing, routes nowhere and is never
            # acknowledged.
            members = metadata_of(e).get("members")
            named = [m for m in members if isinstance(m, str)] if isinstance(members, list) else []
            claims_me = e["type"] == "chat.invite" and (e.get("to_agent") == me() or me() in named)
            if not claims_me:
                continue
        inner, why, sender_host, _ = open_inner(e)
        if why is None:
            if scope_verified(e) if scope_verified is not None else scope_key(scope_of(e)) in scopes:
                # A copy of a folded box is the event it claims to be only
                # once the box itself verifies: the scope fields come from
                # the relay row, so a damaged or edited copy that still
                # quotes a folded box's envelope is reported, not taken for
                # the original.
                continue
            after = inner.get("after") or []
            why = (f"the box opens, but an event it follows ({', '.join(after[:4])}) is not here yet, or its sender is not placed in this chat" if after else "the box opens, but its sender is not placed in this chat") + (f" (sealed by {sender_host})" if sender_host else "")
        out.append((cid, {"id": e["id"], "chat": handle_text(cid), "from": handle_text(e.get("from_agent")), "type": e["type"], "at": e.get("created_at"), "reason": inert(why)[:REASON_CHARS], "untrusted": True}))
    return out


def _observed_unexpired(event: dict) -> bool:
    """Whether this handle holds a first observation of the event that has
    not run out: one a whole-room walk started, or its own reading of
    that chat, and nothing has settled yet."""
    observed = _OBSERVATION_LOCAL.observed if getattr(_OBSERVATION_LOCAL, "active", False) else _first_seen_unverified()
    first = observed.get(_observation_key(event))
    return first is not None and time.time() - first < HOLD_S


def _not_mine(verified: list[dict], events: list[dict]):
    """Whether a chat event belongs to a chat the reading handle is no
    member of and cannot come to be: no event names the handle there, in
    the fold's listing or among the events about to be walked, and the
    room shows the chat's invitation, so its membership is a fact and not
    an invitation still on its way. Only a fold made for one handle knows
    the first; a whole-room fold judges every chat and holds what it could
    not verify. An arrival the fold has not seen is judged by the walk's
    own events, never by the fold's older listing alone."""
    scope = getattr(verified, "scope", None)
    if scope is None:
        return lambda event: False
    handle = me()
    scope = set(scope)
    opened = set(getattr(verified, "opened", ()))
    for event in events:
        kind = event.get("type")
        cid = event.get("correlation_id") or ""
        if kind in CHAT_TYPES and _names(event, handle):
            scope.add(cid)
        if kind == "chat.invite":
            opened.add(cid)
    return lambda event: (event.get("correlation_id") or "") not in scope and (event.get("correlation_id") or "") in opened


def unreadable_events(chat_id: str | None = None, chats: dict[str, dict] | None = None, since: str | None = None) -> list[dict]:
    """For the reading handle: the chats that can be its and the one it
    names, walked as its own cursors walk them. With neither, the whole
    room, as every chat's host."""
    mine = chat_id is not None or chats is not None
    with _observation_transition():
        _reclaim_observations_locked(verified_chats(only=me(), about=(chat_id,))[0] if mine else None)
        return _unreadable_events(chat_id, chats, since)


def _unreadable_events(chat_id: str | None, chats: dict[str, dict] | None, since: str | None) -> list[dict]:
    """The bounded error view: chat-room events this host could not accept,
    newest last, at most UNREADABLE_LIMIT within the hold and ahead of the
    observation cursor, each with its
    bounded reason and the identifiers the event claims, which nothing
    verified. They change no chat's state, route to nobody and are never
    acknowledged; they are shown so a damaged or misdirected body is a
    fact a reader sees, not a silence."""
    if chat_id:
        # The chat asked about is opened whole, whoever asks: its damaged
        # rows are a fact a reader sees, member or not.
        verified, _, _ = verified_chats(chat_id, only=me(), about=(chat_id,))
    elif chats is not None:
        verified, _, _ = verified_chats(only=me())
    else:
        verified, _, _ = verified_chats()
    events = _OBSERVATION_LOCAL.reconciled_events
    observation_cursor = read_state(observation_cursor_name()).get("cursor")
    if observation_cursor is not None and observation_cursor != _OBSERVATION_LOCAL.reconciled_cursor:
        position = next((index for index, event in enumerate(events) if event["id"] == observation_cursor), None)
        events = events[position + 1:] if position is not None else []
    if observation_cursor is None and since:
        position = next((index for index, event in enumerate(events) if event["id"] == since), None)
        if position is None:
            _reset_observations()
            _reclaim_observations_locked()
            events = _OBSERVATION_LOCAL.reconciled_events
            observation_cursor = read_state(observation_cursor_name()).get("cursor")
            if observation_cursor is not None and observation_cursor != _OBSERVATION_LOCAL.reconciled_cursor:
                position = next((index for index, event in enumerate(events) if event["id"] == observation_cursor), None)
                events = events[position + 1:] if position is not None else []
        else:
            events = events[position + 1:]
    if chat_id:
        events = [event for event in events if (event.get("correlation_id") or "") == chat_id]
    out = _fold_unreadable(verified, events, chats)
    return [u for _, u in out[-UNREADABLE_LIMIT:]]


def _unreadable_events_by_chat(chats: dict[str, dict], verified: list[dict], events: list[dict], observe: bool = True,
                               scope_verified=None) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for cid, unreadable in _fold_unreadable(verified, events, chats, observe, scope_verified):
        out.setdefault(cid, []).append(unreadable)
    return {cid: items[-UNREADABLE_LIMIT:] for cid, items in out.items()}


def render_unreadable(u: dict) -> str:
    return f"[{u['chat']}] unreadable {u['type'].split('.', 1)[1]} claiming to be from {u['from']} (unverified): {u['reason']}"


def chat_frontier(chat_id: str) -> list[str]:
    """The keys of the chat's folded events that nothing folded follows:
    what a new event must name so a reader folds it only after them."""
    history = chat_events(chat_id)
    followed = {k for e in history for k in e.get("after") or []}
    return [e["key"] for e in history if e["key"] not in followed]


def chat_binding(chat_id: str) -> tuple[set[str] | None, dict[str, str]]:
    """The two hosts a chat is sealed between, from its keys, and the host
    each handle has spoken from. None for a pre-sealing chat that no sealed
    event has fixed yet."""
    _, hosts, handles = verified_chats(chat_id)
    return hosts.get(chat_id), handles.get(chat_id, {})


_CHAT_HOSTS_CACHE: dict = {"path": None, "mtime": None, "hosts": {}}


def _chat_record_name(cid: str) -> str:
    return cid if re.fullmatch(r"[A-Za-z0-9._-]{1,128}", cid) else hashlib.sha256(cid.encode()).hexdigest()


def recorded_chat_hosts() -> dict[str, set[str]]:
    """chat id -> its host pair, as this host first saw it fixed by keys.
    A chat's hosts are a fact about its opening, not about whichever box
    claims the earliest moment: once seen, they are kept, so a pinned
    third host cannot re-open an existing chat with a backdated invite.
    One immutable file per chat, so any number of readers, agents,
    courier and ledger alike, record concurrently without losing one."""
    path = _key_path(CHAT_HOSTS_NAME)
    try:
        mtime = path.stat().st_mtime_ns if path.is_dir() else None
    except OSError:
        mtime = None
    if _CHAT_HOSTS_CACHE["path"] == str(path) and _CHAT_HOSTS_CACHE["mtime"] == mtime:
        return _CHAT_HOSTS_CACHE["hosts"]
    hosts: dict[str, set[str]] = {}
    if mtime is not None:
        for entry in path.iterdir():
            try:
                raw = json.loads(entry.read_text())
            except (OSError, ValueError):
                continue
            cid, pair = raw.get("chat") if isinstance(raw, dict) else None, raw.get("hosts") if isinstance(raw, dict) else None
            if isinstance(cid, str) and isinstance(pair, list) and pair and all(isinstance(h, str) for h in pair):
                hosts[cid] = set(pair)
    _CHAT_HOSTS_CACHE.update(path=str(path), mtime=mtime, hosts=hosts)
    return hosts


def _record_chat_hosts(fixed: dict[str, set[str]]) -> None:
    known = recorded_chat_hosts()
    new = {cid: pair for cid, pair in fixed.items() if cid not in known}
    if not new:
        return
    path = _key_path(CHAT_HOSTS_NAME)
    path.mkdir(mode=0o700, exist_ok=True)
    for cid, pair in new.items():
        # Created exclusively: the first process to see a chat records it,
        # and every later one finds the record and writes nothing.
        try:
            fd = os.open(path / _chat_record_name(cid), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps({"chat": cid, "hosts": sorted(pair)}, sort_keys=True) + "\n")
    _CHAT_HOSTS_CACHE.update(path=None)


class _Fold(list):
    """The events verified_chats verified, carrying what its scope knows:
    None for the whole room; else every chat that can be `handle`'s, and
    every chat the listing shows an invitation for. A handle's cursors
    read both, to pass the chats that cannot come to be that handle's as
    settled, as a whole-room fold finds them once they verify."""
    scope: set[str] | None
    opened: frozenset[str]

    def __init__(self, events=(), scope: set[str] | None = None, opened=()) -> None:
        super().__init__(events)
        self.scope = scope
        self.opened = frozenset(opened)


def _names(event: dict, handle: str) -> bool:
    """Whether an event's relay row names `handle`: as its writer, its
    recipient, a member, or the member a join adds. These are the outer
    copies of fields a box binds, so on their own they place nobody
    anywhere. They decide only which chats a reader for `handle` opens."""
    meta = metadata_of(event)
    members = meta.get("members")
    return (event.get("from_agent") == handle or event.get("to_agent") == handle or meta.get("member") == handle
            or (isinstance(members, list) and handle in members))


def chat_scope(events: list[dict], handle: str) -> set[str]:
    """The chats `handle` can ever be a member of: every chat with an event
    that names it. A member joins a chat only through its invitation's
    writer, member list and recipient, or through the member a join names,
    and the fold admits each of those only once its box has verified the
    same name. A chat no event names the handle in cannot make it a
    member, whatever its boxes hold."""
    return {e.get("correlation_id") or "" for e in events if e["type"] in CHAT_TYPES and _names(e, handle)}


def verified_chats(chat_id: str | None = None, events: list[dict] | None = None, only: str | None = None,
                   about=()) -> tuple[list[dict], dict[str, set[str] | None], dict[str, dict[str, str]]]:
    """With `only`, a reader for that handle folds the chats that can be
    its alone: every chat with an event naming it, each opened whole and
    judged by every rule below, and no other, plus the chats `about`
    names, ones the reader asked to see though they cannot be its own.
    What that reader keeps is what a whole-room fold keeps for those
    chats, so its cost is those chats and not the history beside them.
    A scope is made over the whole room's events, so a caller that
    supplies part of the room passes none: its list is judged as it is."""
    memoize = events is None and _VERIFIED_CHATS_SNAPSHOT is not None
    about = tuple(c for c in about if c)
    scoped = only is not None
    memo = ("scope", only, chat_id, about) if scoped else chat_id
    if memoize and memo in _VERIFIED_CHATS_SNAPSHOT:
        return _VERIFIED_CHATS_SNAPSHOT[memo]
    if memoize and scoped and chat_id is None:
        # A fold already made for this handle is the same work when it
        # covers the chats asked about here: one listing a read.
        for key, cached in _VERIFIED_CHATS_SNAPSHOT.items():
            if isinstance(key, tuple) and key[1] == only and key[2] is None and set(about) <= (getattr(cached[0], "scope", None) or set()):
                return cached
    if events is None:
        events = list_events(room=ROOM_CHAT, correlation_id=chat_id) if chat_id else list_events(room=ROOM_CHAT)
    listed = events
    scope = None
    opened = ()
    if scoped:
        scope = chat_scope(events, only) | set(about)
        opened = {e.get("correlation_id") or "" for e in listed if e.get("type") == "chat.invite"}
        events = [e for e in events if (e.get("correlation_id") or "") in scope]
    # Per chat: the two hosts its opening box named, and the host each
    # handle first spoke from. Both come from keys, never from presence or
    # from a field of the event, so a later announcement, however worded,
    # cannot move a participant to another host or let a third host in.
    # A pre-sealing chat has no keys to name its hosts; the first sealed
    # event, whose keys are pinned, fixes them. A missing entry means the
    # chat has not been seen; None means seen, not yet fixed.
    chat_hosts: dict[str, set[str] | None] = {cid: set(h) for cid, h in recorded_chat_hosts().items()
                                              if (not chat_id or cid == chat_id) and (scope is None or cid in scope)}
    handle_host: dict[str, dict[str, str]] = {}
    my_host = socket.gethostname()
    candidates = []
    for e in events:
        if e["type"] not in CHAT_TYPES:
            continue
        inner, unreadable, sender_host, recipient_host = open_inner(e)
        if unreadable:
            continue
        sealed = isinstance(metadata_of(e).get("enc"), dict)
        key = (metadata_of(e).get("enc") or {}).get("eid") if sealed else e["id"]
        candidates.append((key, e, inner, sealed, sender_host, recipient_host))
    # A host's own key speaks for its own agents, so a box this host sealed
    # places its writer without presence. Only the writers of boxes another
    # host sealed are looked up, one relay listing each: a room sealed on
    # one host asks the relay for no presence at all.
    vouched = authenticated_hosts(handles={e.get("from_agent") or "" for _, e, _, _, sender_host, _ in candidates if sender_host != my_host})
    # An event's id is scoped to its chat and to the key that sealed it:
    # the same id there twice is one event when the boxes are the same
    # bytes, and a copy under another relay id is not a second one; two
    # different boxes under one id from one key are that key's own
    # conflict, and neither counts. A box from any other key under that
    # id is that key's own event, judged on its own, so no third host can
    # invalidate an event by reusing its id. Every replica keeps the same
    # one.
    by_id: dict[tuple[str, str, str], list] = {}
    for c in candidates:
        if c[3]:
            by_id.setdefault((c[1].get("correlation_id") or "", c[0], c[2].get("from_fp") or ""), []).append(c)
    kept = []
    for c in candidates:
        if c[3]:
            group = by_id[(c[1].get("correlation_id") or "", c[0], c[2].get("from_fp") or "")]
            if len({x[1].get("body") for x in group}) > 1 or c is not group[0]:
                continue
        kept.append(c)
    # Recorded plaintext history is this host's own, from before sealing:
    # it keeps its recorded order and binds nothing, and a chat it opens
    # exists for the sealed events that continue it.
    # Who a recorded chat's members were, from its own plaintext: only one
    # of them may write the first sealed event that fixes its host pair.
    legacy_members: dict[str, set[str]] = {}
    for c in kept:
        if c[3]:
            continue
        e, cid = c[1], c[1].get("correlation_id") or ""
        meta = metadata_of(e)
        if e["type"] == "chat.invite":
            chat_hosts.setdefault(cid, None)
            named = [m for m in meta.get("members") or [] if isinstance(m, str)] if isinstance(meta.get("members"), list) else []
            legacy_members.setdefault(cid, set()).update([e.get("from_agent") or ""] + named + ([e["to_agent"]] if isinstance(e.get("to_agent"), str) else []))
        elif e["type"] == "chat.join" and isinstance(meta.get("member"), str):
            legacy_members.setdefault(cid, set()).add(meta["member"])

    def accept(c) -> bool:
        """Whether a sealed event belongs to its chat's verified fold: its
        key from one of the chat's two hosts, its handle placed on the
        host that sealed it, and a chat that exists."""
        _, e, inner, _, sender_host, recipient_host = c
        # A pinned key proves which host sealed the event, not that the
        # handle it speaks as lives there: a remote handle's host is the
        # one whose own key vouched for it in presence, and the sealing
        # key must be that host's. This host's key speaks for its own
        # agents by construction.
        if sender_host != my_host and vouched.get(e.get("from_agent") or "") != sender_host:
            return False
        cid = e.get("correlation_id") or ""
        if e["type"] == "chat.invite" and cid != chat_id_for(inner.get("from_fp") or "", c[0]):
            return False  # a sealed chat's id is derived from its opener's key; this key did not open this chat
        if cid not in chat_hosts:
            if e["type"] != "chat.invite":
                return False  # a chat exists from its invite; nothing precedes it
            chat_hosts[cid] = {sender_host, recipient_host}
        elif chat_hosts[cid] is None:
            # A recorded chat's pair is fixed by its first sealed event, and
            # only a member of that chat, by its own plaintext, may write it:
            # an outsider's box, however well sealed, fixes nothing.
            if (e.get("from_agent") or "") not in legacy_members.get(cid, set()):
                return False
            chat_hosts[cid] = {sender_host, recipient_host}
        elif sender_host not in chat_hosts[cid] or recipient_host not in chat_hosts[cid]:
            return False  # a key from outside the chat's two hosts
        bound = handle_host.setdefault(cid, {})
        who = e.get("from_agent") or ""
        return bound.setdefault(who, sender_host) == sender_host  # else this handle already speaks from another host

    # Every replica folds the same sealed events in the same order: by the
    # moment each box says it was written, then by its key, and each only
    # after every event it names as its frontier has been accepted into
    # the same chat's fold. An event whose predecessor is not here, or
    # not accepted yet, waits, however long: folding it without what its
    # writer saw would route it against a membership the writer did not
    # see. The sealed events take, in that order, the places sealed
    # events had in the relay's.
    accepted: set[tuple[str, str]] = {(c[1].get("correlation_id") or "", c[0]) for c in kept if not c[3]}
    accepted_sealed = []
    pending = sorted((c for c in kept if c[3]), key=lambda c: (c[2]["at"], c[0]))
    while pending:
        progressed = False
        for c in list(pending):
            cid = c[1].get("correlation_id") or ""
            if all((cid, k) in accepted for k in c[2].get("after") or []):
                pending.remove(c)
                progressed = True
                if accept(c):
                    accepted.add((cid, c[0]))
                    accepted_sealed.append(c)
        if not progressed:
            break  # what remains waits for a predecessor that is not here, or not accepted
    _record_chat_hosts({cid: h for cid, h in chat_hosts.items() if h})
    # Each chat's sealed events take, in that order, the places that chat's
    # sealed events had in the relay's: where a sealed continuation lands
    # among a chat's recorded plaintext is that chat's own fact, and no
    # other chat's position may move it.
    places: dict[str, list] = {}
    for c in accepted_sealed:
        places.setdefault(c[1].get("correlation_id") or "", []).append(c)
    slots = {cid: iter(accepted) for cid, accepted in places.items()}
    out = []
    for c in kept:
        if c[3]:
            c = next(slots.get(c[1].get("correlation_id") or "", iter(())), None)
            if c is None:
                continue
        elif (c[1].get("correlation_id") or "") not in chat_hosts:
            continue  # a chat exists from its invite; nothing precedes it
        key, e, inner, _, _, _ = c
        text = inner.get("text")
        # The fold judges content by what the box held, never by the
        # ciphertext: a sealed message of nothing is inert, and the
        # opened text rides with the event as `text`.
        out.append(dict(e, text=text if isinstance(text, str) else "", key=key, sealed_by=inner.get("from_fp"), after=list(inner.get("after") or []), at=inner.get("at")))
    result = _Fold(out, scope, opened), chat_hosts, handle_host
    if memoize:
        _VERIFIED_CHATS_SNAPSHOT[memo] = result
    return result


def chat_state(events: list[dict], state: dict | None = None) -> dict:
    """Fold one chat's events.

    With `state`, an earlier fold as a stored record keeps it, the fold
    continues over `events` alone: the content of what came before is not
    read again.

    Members come from the first invitation's member list (pairs opened
    before rooms existed name the peer in `to_agent` instead), plus later
    joins by members. Only a member's events count. Every event is routed
    against the membership at that moment, recorded in `routes`, so a
    member added later never receives earlier traffic and one who left
    keeps what was sent before they went. Hosted chats end only when the
    opener ends them. Unmarked historical events retain their quorum and
    timed-force meaning.
    """
    if state is None:
        state = {"id": None, "members": [], "left": set(), "agreed": set(), "state": "none", "opened_by": None, "close_requested_by": None, "closed_by": None, "close_cause": None, "hosted": False, "last": None, "messages": 0, "routes": {}, "accepted": set(), "forced": False, "opened_at": None, "left_at": {}, "agreed_at": {}}
    else:
        state = dict(state)

    def add(handle):
        if handle and handle != "*" and handle != state["id"] and handle not in state["members"]:
            state["members"].append(handle)

    def current(sender):
        return [m for m in state["members"] if m != sender and m not in state["left"]]

    for e in events:
        state["id"] = e.get("correlation_id")
        meta = metadata_of(e)
        t = e["type"]
        sender = e.get("from_agent")
        if t == "chat.invite" and not state["members"]:
            add(sender)
            for m in (meta.get("members") if isinstance(meta.get("members"), list) else []) or []:
                add(m)
            add(e.get("to_agent"))
            state.update(state="invited", opened_by=sender, opened_at=e["created_at"], hosted=meta.get("lifecycle") == "hosted")
            state["last"] = e["created_at"]
            state["routes"][e["id"]] = current(sender)
            state["accepted"].add(e["id"])
            continue
        opener_close = (t == "chat.closed" and sender == state["opened_by"]
                        and meta.get("close") == "opener" and meta.get("lifecycle") == "hosted")
        # A legacy opener may have left without ending the chat. A new end
        # keeps their close authority without rejoining or restoring delivery.
        if sender not in state["members"] or (sender in state["left"] and not opener_close):
            state["routes"][e["id"]] = []  # an outsider's event reaches nobody
            continue
        if state["state"] in ("closed", "declined"):
            state["routes"][e["id"]] = []
            continue
        to = e.get("to_agent") or ""
        recipients = current(sender)
        if to and to not in (state["id"], "*"):
            recipients = [to] if to in recipients else []
        hosted = state["hosted"] or meta.get("lifecycle") == "hosted"
        if hosted:
            member = meta.get("member")
            valid_join = (t == "chat.join" and isinstance(member, str)
                          and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", member)
                          and member != state["id"] and member not in state["members"])
            content = e["text"] if "text" in e else e.get("body")
            valid_message = t == "chat.message" and isinstance(content, str) and content.strip() and recipients
            if not (t == "chat.accept" or valid_message or valid_join or opener_close
                    or (t in ("chat.leave", "chat.decline") and sender != state["opened_by"])):
                state["routes"][e["id"]] = []
                continue
        if hosted and not state["hosted"]:
            # A new action adopts the hosted rules without reinterpreting
            # earlier events or completing an old agreement on someone's leave.
            state["hosted"] = True
            if state["state"] == "closing":
                state["state"] = "open"
            state["agreed"].clear()
            state["agreed_at"].clear()
            state["close_requested_by"] = None
        if t == "chat.join" and state["state"] == "closing":
            state["routes"][e["id"]] = []
            continue
        if t == "chat.closed":
            silence = _seconds_between(state["last"], e["created_at"])
            legacy_force = not hosted and state["state"] == "closing" and sender == state["close_requested_by"] and silence >= CLOSE_TIMEOUT_S
            if opener_close or legacy_force:
                state["state"] = "closed"
                state["forced"] = legacy_force
                state["close_cause"] = "forced" if legacy_force else "opener"
                state["closed_by"] = sender
                state["last"] = e["created_at"]
                state["routes"][e["id"]] = current(sender)
                state["accepted"].add(e["id"])
            else:
                state["routes"][e["id"]] = []
            continue
        state["last"] = e["created_at"]
        state["accepted"].add(e["id"])
        if t == "chat.join":
            add(meta.get("member"))
            state["left"].discard(meta.get("member"))
        if t == "chat.join" or to == state["id"] or not to or to == "*":
            state["routes"][e["id"]] = current(sender)
        else:
            # A handle-addressed event stays inside the member set of its moment.
            state["routes"][e["id"]] = [to] if to in current(sender) else []
        if t == "chat.leave" or t == "chat.decline":
            state["left"].add(sender)
            state["left_at"][sender] = e["created_at"]
            state["agreed"].discard(sender)
            if not hosted and t == "chat.decline" and state["state"] == "invited":
                state["state"] = "declined"
                state["close_cause"] = "declined"
        elif t in ("chat.accept", "chat.message") and state["state"] in ("invited", "open"):
            state["state"] = "open"
        elif t in ("chat.close-request", "chat.close-ack"):
            state["agreed"].add(sender)
            state["agreed_at"].setdefault(sender, e["created_at"])
            state["close_requested_by"] = state["close_requested_by"] or sender
            state["state"] = "closing"
        if t == "chat.message":
            state["messages"] += 1
        remaining = [m for m in state["members"] if m not in state["left"]]
        if not hosted and state["state"] == "closing" and remaining and all(m in state["agreed"] for m in remaining):
            state["state"] = "closed"
            # A quorum close names the member whose agreement completed it;
            # a departure that leaves everyone remaining agreed names nobody.
            if t in ("chat.close-request", "chat.close-ack"):
                state["closed_by"] = state["closed_by"] or sender
                state["close_cause"] = "quorum"
            else:
                state["close_cause"] = "departure"
        if not hosted and state["state"] in ("invited", "open", "closing") and len(remaining) < 2 and state["left"]:
            state["state"] = "closed"
            state["close_cause"] = "departure"
    state["parties"] = set(state["members"])
    return state


def all_chats(only: str | None = None) -> dict[str, dict]:
    grouped: dict[str, list] = {}
    for e in chat_events(only=only):
        grouped.setdefault(e.get("correlation_id") or "", []).append(e)
    return {cid: chat_state(evs) for cid, evs in grouped.items() if cid}


def my_chats() -> dict[str, dict]:
    # Only a chat with an event naming me can be mine, so the fold opens
    # those alone: a reader's cost is its own chats, not the room's.
    return {cid: st for cid, st in all_chats(only=me()).items() if me() in st["members"]}


def recipients_of(e: dict, chats: dict[str, dict]) -> list[str]:
    """Who a chat event is for, as routed when it happened."""
    st = chats.get(e.get("correlation_id") or "")
    if st is None:
        return []
    return list(st["routes"].get(e["id"], []))


def visible_history(events: list[dict], st: dict, handle: str) -> list[dict]:
    """Shared context through participation, excluding rejected attempts."""
    if handle not in st["members"]:
        return []
    cutoff = None
    if handle in st["left"]:
        cutoff = next((e["id"] for e in reversed(events) if e["id"] in st["accepted"]
                       and e.get("from_agent") == handle and e["type"] in ("chat.leave", "chat.decline")), None)
    visible = []
    departed = False
    for e in events:
        if e["id"] in st["accepted"] and (not departed or e.get("from_agent") == handle):
            visible.append(e)
        if e["id"] == cutoff:
            departed = True
    return visible


def participation_state(st: dict, handle: str) -> str:
    """Project a local departure without relabeling legacy terminal facts."""
    if handle in st["left"] and (st["hosted"] or st["state"] in ("invited", "open", "closing")):
        return "left"
    return st["state"]


def open_chat_with(*peers: str) -> str | None:
    wanted = set(peers)
    for cid, st in my_chats().items():
        others = {m for m in st["members"] if m != me() and m not in st["left"]}
        if others == wanted and st["state"] in ("invited", "open", "closing") and me() not in st["left"]:
            return cid
    return None


def other_members(state: dict | None) -> list[str]:
    return [p for p in state["members"] if p != me() and p not in state["left"]] if state else []


def peer_of(state: dict) -> str:
    return ", ".join(other_members(state)) or "?"


def require_recipient(cid: str, st: dict | None) -> None:
    if not other_members(st):
        raise SystemExit(f"[{cid}] no other participants remain; nothing to send")


def new_chat_id() -> str:
    return f"chat-{secrets.token_hex(4)}"


def chat_id_for(opener_fp: str, eid: str) -> str:
    """A sealed chat's id is derived from the key that opened it and its
    invitation's box id, so the chat's identity is the opener's: no other
    key can open, re-open or claim a chat under that id, on any replica,
    however its invitation is dated."""
    return "chat-" + hashlib.sha256(f"{opener_fp}:{eid}".encode()).hexdigest()[:12]


def require_live_member(cid: str, st: dict, action: str) -> None:
    if st["state"] in ("closed", "declined"):
        raise SystemExit(f"[{cid}] is {st['state']}; nothing to {action}")
    if me() in st["left"] or me() not in st["members"]:
        raise SystemExit(f"[{cid}] you are not in this chat")


def resolve_chat(argument: str | None, text: list[str] | None = None) -> str:
    """A chat id, a participating member's handle, or the only live chat.

    A first word that names neither is the start of the message, so
    `a2a end thanks all` works when there is one chat to end.
    """
    chats = my_chats()
    if argument:
        if argument in chats:
            return argument
        with_member = {cid: st for cid, st in chats.items() if argument in st["members"]}
        if with_member:
            live_with = [cid for cid, st in with_member.items() if argument not in st["left"] and st["state"] in ("invited", "open", "closing") and me() not in st["left"]]
            if len(live_with) == 1:
                return live_with[0]
            if not live_with:
                raise SystemExit(f"no live chat with '{argument}' (try: `a2a status`)")
            raise SystemExit(f"several open chats with '{argument}'; name one: " + ", ".join(live_with))
        if text is not None:
            text.insert(0, argument)
        else:
            raise SystemExit(f"no chat '{argument}' (try: `a2a status`)")
    live = [cid for cid, st in chats.items() if st["state"] in ("invited", "open", "closing") and me() not in st["left"]]
    if len(live) == 1:
        return live[0]
    if not live:
        raise SystemExit('no open chat; use `a2a chat PEER "Hello"` to start one, or `a2a status --all` for history')
    raise SystemExit("several open chats; name one: " + ", ".join(live))


# ── Inbox ───────────────────────────────────────────────────────────────────


def inbox_cursor_name() -> str:
    return f"inbox-{re.sub(r'[^A-Za-z0-9._-]', '_', me())}.json"


def observation_cursor_name() -> str:
    return f"observation-{re.sub(r'[^A-Za-z0-9._-]', '_', me())}.json"


def observation_recovery_name() -> str:
    return observation_cursor_name() + ".recovery.json"


INBOX_CURSOR_VERSION = 2


def inbox_cursor(*, for_delivery: bool = False) -> str | None:
    state = read_state(inbox_cursor_name())
    # 0.2.3 could advance past a courier delivery without a read receipt.
    # Replay that history for explicit reads and match receipts by scope.
    if for_delivery or state.get("version") == INBOX_CURSOR_VERSION:
        return state.get("cursor")
    return None


_LEGACY_ACK_RECIPIENT_RE = re.compile(r"\b(?:delivered to|uncertain for) (\S+)")


def courier_ack_recipient(a: dict) -> str | None:
    payload = _ack_fields(a)
    recipient = payload.get("recipient") if payload else None
    if recipient is None and a.get("id") in legacy_ack_ids():
        m = _LEGACY_ACK_RECIPIENT_RE.search(a.get("body") or "")
        recipient = m.group(1) if m else None
    return recipient if isinstance(recipient, str) and recipient else None


def seen_ids(*, for_delivery: bool = False) -> set[str]:
    """Events I acknowledged, plus courier deliveries for automatic readers.

    An ack routes back to the message's writer, so a courier names the
    recipient in its body. Only acknowledgements a host's key vouches for
    count: an injected one moves no cursor."""
    # Every acknowledgement counts, wherever the cursor stands: an event
    # read long ago that comes again under a new relay row is matched to
    # its old acknowledgement by the box's identity, not by row order.
    seen = set()
    verified, _, bindings = verified_chats(only=me())
    index = scope_index(verified)
    handle = me()
    events = list_events(room=ROOM_CHAT, type="event.ack")
    candidates = []
    for a in events:
        writer = a.get("from_agent") or ""
        if writer == handle or (for_delivery and writer.startswith("courier@") and courier_ack_recipient(a) == handle):
            candidates.append(a)
    for a in verified_acks(candidates, bindings):
        writer = a.get("from_agent") or ""
        target = ack_target(a, index)
        if writer == handle:
            seen.add(target)
        elif for_delivery and writer.startswith("courier@") and a.get("status") == "ready" and courier_ack_recipient(a) == handle:
            seen.add(target)
    return seen


def addressed_to_me(events: list[dict], chats: dict[str, dict] | None = None) -> list[dict]:
    chats = chats if chats is not None else my_chats()
    return [e for e in events if e["type"] in CHAT_TYPES and e.get("from_agent") != me() and me() in recipients_of(e, chats)]


def unread(since: str | None = None, chat_id: str | None = None, include_left: bool = False, *, for_delivery: bool = False) -> list[dict]:
    cursor = since or inbox_cursor(for_delivery=for_delivery)
    filters = {"room": ROOM_CHAT, "stream": STREAM, "limit": PAGE}
    if chat_id:
        filters["correlation_id"] = chat_id
    chats = my_chats()
    events = [e for e in addressed_to_me(_paged_events_relaxed(filters, cursor), chats)
              if include_left or me() not in chats[e["correlation_id"]]["left"]]
    if not events:
        return []
    seen = seen_ids(for_delivery=for_delivery)
    return [e for e in events if e["id"] not in seen]


def acknowledge_chat(cid: str) -> list[str]:
    """Acting in a chat means I have read what reached me in it, courier
    delivery or not: acknowledge every verified event routed to me that I
    have not acknowledged myself, so the ledger can say `read`. Only what
    this host could verify is acknowledged; an injected event never is."""
    events, _, bindings = verified_chats(cid)
    acks = verified_acks(list_events(room=ROOM_CHAT, correlation_id=cid, type="event.ack"), bindings)
    index = scope_index(events)
    mine = {ack_target(a, index) for a in acks if a.get("from_agent") == me()}
    chats = {cid: chat_state(events)}
    pending = [e for e in addressed_to_me(events, chats) if e["id"] not in mine]
    return mark_read(pending)

def wake_limits(peers: list[str], known: dict[str, dict]) -> list[str]:
    """One note per idle peer whose harness has no receive path that wakes
    an idle session. A busy peer is surfaced by its stop hook at turn end;
    only a peer that is already idle, on a harness whose only native
    receive path rides a lifecycle hook, waits for its user's next
    turn. Scan-only rows (state online, via courier) cannot tell idle
    from busy and stay silent rather than guess."""
    notes = []
    for peer in peers:
        info = known.get(peer) or {}
        if info.get("state") != "idle":
            continue
        harness = info.get("harness")
        if harness == "claude" and info.get("inbox_socket"):
            continue  # the courier's socket rung wakes an idle session
        if harness == "kimi":
            notes.append(f"note: {peer} is idle on kimi; without a background wait, it reads this at its next turn")
        elif harness == "claude":
            notes.append(f"note: {peer} is idle on {harness}; it has no wake while idle and reads this at its next turn")
        elif harness == "codex" and not info.get("native_session"):
            notes.append(f"note: {peer} has no announced codex thread; it sees this message only through an explicit `a2a inbox` or `a2a wait`")
    return notes


def mark_read(events: list[dict]) -> list[str]:
    """Acknowledge in order; return the ids that failed.

    Callers pass subsets (one chat, a few ids), so the cursor is not moved
    to the last of them. It advances only across the prefix of the whole
    inbox in which every event is already seen, so an older unread message
    in another chat is never skipped.
    """
    failed = []
    for e in events:
        if failed:
            failed.append(e["id"])
            continue
        try:
            ack(e, status="applied")
        except LogstreamError:
            failed.append(e["id"])
    advance_cursor()
    return failed


@contextlib.contextmanager
def _observation_transition():
    global _FIRST_SEEN_UNVERIFIED
    if getattr(_OBSERVATION_LOCAL, "active", False):
        yield False
        return
    with open(_state_path(observation_cursor_name() + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        recovery = read_state(observation_recovery_name())
        _OBSERVATION_LOCAL.recovering = bool(recovery.get("dirty"))
        _OBSERVATION_LOCAL.reset = bool(recovery.get("reset"))
        write_state(observation_recovery_name(), {"dirty": True, "reset": _OBSERVATION_LOCAL.reset})
        _OBSERVATION_LOCAL.observed = _read_first_seen_unverified()
        prefix = f"{me()}|"
        def owned():
            return {k: v for k, v in _OBSERVATION_LOCAL.observed.items() if k.startswith(prefix)}

        original = owned()
        _OBSERVATION_LOCAL.owner_count = len(original)
        _OBSERVATION_LOCAL.active = True
        completed = False
        try:
            yield True
            completed = True
        finally:
            try:
                # The handle lock serializes changes to this prefix. Only
                # a changed prefix needs to merge with other handles.
                current = owned()
                if current == original:
                    _FIRST_SEEN_UNVERIFIED = _OBSERVATION_LOCAL.observed
                else:
                    with open(_state_path("first-seen-unverified.lock"), "a") as state_lock:
                        fcntl.flock(state_lock, fcntl.LOCK_EX)
                        stored = _read_first_seen_unverified()
                        merged = {key: value for key, value in stored.items() if not key.startswith(prefix)}
                        merged.update(current)
                        if merged != stored:
                            write_state("first-seen-unverified.json", {"observed": merged})
                        _FIRST_SEEN_UNVERIFIED = merged
                        fcntl.flock(state_lock, fcntl.LOCK_UN)
                if completed:
                    write_state(observation_recovery_name(), {})
            finally:
                _OBSERVATION_LOCAL.active = False
                del _OBSERVATION_LOCAL.observed
                del _OBSERVATION_LOCAL.owner_count
                del _OBSERVATION_LOCAL.recovering
                del _OBSERVATION_LOCAL.reset
                if hasattr(_OBSERVATION_LOCAL, "reconciled_cursor"):
                    del _OBSERVATION_LOCAL.reconciled_cursor
                    del _OBSERVATION_LOCAL.reconciled_events
                fcntl.flock(lock, fcntl.LOCK_UN)


def _reclaim_observations() -> None:
    with _observation_transition() as entered:
        if entered:
            _reclaim_observations_locked()


def _reclaim_observations_locked(verified: list[dict] | None = None, events: list[dict] | None = None) -> None:
    """Observe in relay order and reclaim the contiguous settled prefix."""
    filters = {"room": ROOM_CHAT, "stream": STREAM, "limit": PAGE}
    if getattr(_OBSERVATION_LOCAL, "recovering", False) and getattr(_OBSERVATION_LOCAL, "reset", False):
        _reset_observations()
    cursor = read_state(observation_cursor_name()).get("cursor")
    if verified is None:
        verified, _, _ = verified_chats()
    verified_ids = {e["id"] for e in verified}
    _release_observations(verified)
    supplied = events is not None
    seen = None  # the room as last listed whole, when this walk listed it
    recovering = getattr(_OBSERVATION_LOCAL, "recovering", False) and cursor is not None
    if recovering:
        events = list(_paged_events_relaxed(filters, None, on_reset=_reset_observations))
        seen = events
        position = next((index for index, event in enumerate(events) if event["id"] == cursor), None)
        if position is None:
            _reset_observations()
        else:
            _release_observations(events[:position + 1])
            events = events[position + 1:]
    elif events is None:
        events = _paged_events_relaxed(filters, cursor, on_reset=_reset_observations)
    elif cursor is not None:
        position = next((index for index, event in enumerate(events) if event["id"] == cursor), None)
        if position is None:
            recovered = _paged_events_relaxed(filters, cursor, on_reset=_reset_observations)
            if read_state(observation_cursor_name()).get("cursor") == cursor:
                return
            events = recovered
        else:
            events = events[position + 1:]
    events = list(events)
    if cursor is None:
        prefix = f"{me()}|"
        known = {_observation_key(event) for event in events}
        orphans = {key for key in _OBSERVATION_LOCAL.observed if key.startswith(prefix) and key not in known}
        if orphans and supplied and not recovering:
            events = list(_paged_events_relaxed(filters, None, on_reset=_reset_observations))
            seen = events
            known = {_observation_key(event) for event in events}
            orphans = {key for key in _OBSERVATION_LOCAL.observed if key.startswith(prefix) and key not in known}
        _release_observation_keys(orphans)
    events = list(events)
    _OBSERVATION_LOCAL.reconciled_cursor = cursor
    _OBSERVATION_LOCAL.reconciled_events = events
    # The scope is reconciled with everything this walk has listed: an
    # arrival the fold has not seen is judged here, never passed unseen.
    not_mine = _not_mine(verified, events if seen is None else seen)
    settled = []
    blocked = None
    for index, e in enumerate(events):
        if e["type"] not in CHAT_TYPES:
            continue
        if e["id"] in verified_ids:
            settled.append(e)
            continue
        # A chat that cannot be mine is passed as settled here, never
        # held: this handle's fold did not open it, and nothing it decides
        # waits on it. A hold this handle did start on it, by reading that
        # chat, is kept until it runs out, as any hold is.
        if not_mine(e):
            if _observed_unexpired(e):
                blocked = index
                break
            settled.append(e)
            continue
        if not _hold_expired(e):
            blocked = index
            break
        settled.append(e)
    if settled:
        write_state(observation_cursor_name(), {"version": INBOX_CURSOR_VERSION, "cursor": settled[-1]["id"],
                                               "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        for e in settled:
            _settle_observation(e, persist=False)
    for e in events[blocked if blocked is not None else len(events):]:
        if e["type"] in CHAT_TYPES and e["id"] not in verified_ids and not not_mine(e):
            _hold_expired(e)


def advance_cursor() -> None:
    with _observation_transition():
        _reclaim_observations_locked(verified_chats(only=me())[0])
        _advance_inbox_cursor()


def _advance_inbox_cursor() -> None:
    cursor = inbox_cursor()
    filters = {"room": ROOM_CHAT, "stream": STREAM, "limit": PAGE}
    verified, _, _ = verified_chats(only=me())
    verified_ids = {e["id"] for e in verified}
    chats = my_chats()
    seen = seen_ids()
    observation_cursor = read_state(observation_cursor_name()).get("cursor")
    events = list(_paged_events_relaxed(filters, cursor, on_reset=_reset_observations))
    # A chat that cannot be mine is neither waited on nor advanced over.
    not_mine = _not_mine(verified, events)
    in_observation_prefix = any(e["id"] == observation_cursor for e in events)
    new_cursor = None
    settled = []
    # The inbox advances only across its own contiguous settled prefix of
    # verified, acknowledged events and observations whose full hold expired.
    for e in events:
        if e["type"] not in CHAT_TYPES:
            continue
        observation_settled = in_observation_prefix
        if e["id"] == observation_cursor:
            in_observation_prefix = False
        if not_mine(e):
            if _observed_unexpired(e) and not observation_settled:
                break  # behind a live hold of mine on it, as behind any unverified event
            continue
        if e["id"] not in verified_ids:
            if not observation_settled:
                _hold_expired(e)
                break
            settled.append(e)
            new_cursor = e["id"]
            continue
        if e.get("from_agent") != me() and me() in recipients_of(e, chats):
            if e["id"] not in seen:
                break
            settled.append(e)
            new_cursor = e["id"]
    if new_cursor:
        write_state(inbox_cursor_name(), {"version": INBOX_CURSOR_VERSION, "cursor": new_cursor,
                                          "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        for e in settled:
            _settle_observation(e, inbox=True, persist=False)


def _report_unacked(failed: list[str]) -> None:
    if failed:
        raise SystemExit(f"a2a: {len(failed)} message(s) could not be acknowledged and stay unread")


def human_text(value, *, layout=True) -> str:
    """Keep text layout, but make terminal control characters visible."""
    out = []
    for char in str(value):
        code = ord(char)
        if (layout and char in "\n\t") or char.isprintable():
            out.append(char)
        elif char in "\r\n\t":
            out.append({"\r": "\\r", "\n": "\\n", "\t": "\\t"}[char])
        else:
            out.append(f"\\x{code:02x}" if code < 256 else (f"\\u{code:04x}" if code <= 0xffff else f"\\U{code:08x}"))
    return "".join(out)


class ProseWrapper(textwrap.TextWrapper):
    def _split(self, text):
        # Inline command examples remain copyable across narrow error displays.
        return re.findall(r"`[^`]*`|[^\s`]+|\s+|`", text)


def human_prose(value, *, indent="", continuation="") -> str:
    wrapper = ProseWrapper(width=terminal_width(), initial_indent=indent,
                           subsequent_indent=continuation, break_long_words=False,
                           break_on_hyphens=False)
    return wrapper.fill(human_text(value, layout=False))


def human_fields(fields: list[tuple[str, object]]) -> str:
    return "\n".join(human_prose(f"{label}: {value}", indent="  ", continuation="    > ")
                     for label, value in fields)


def human_event(e: dict) -> str:
    # Native hook rendering remains separate; do not strip or reflow bodies.
    who, cid = e.get("from_agent"), e.get("correlation_id")
    kind = e["type"].split(".", 1)[1]
    meta = metadata_of(e)
    actions = {
        "message": "Message", "accept": "Accepted the chat",
        "decline": "Declined the chat", "leave": "Left the chat",
        "close-request": "Proposed ending the chat under the legacy agreement rules",
        "close-ack": "Agreed to end the chat", "closed": "Closed the chat",
    }
    action = actions.get(kind, kind)
    if kind == "invite":
        others = [m for m in (meta.get("members") or [e.get("to_agent")]) if m and m != who]
        action = "Opened a chat with " + ", ".join(others)
    elif kind == "join":
        action = "Added " + str(meta.get("member"))
    body, unreadable = open_body(e)
    chat = f"[{human_text(cid, layout=False)}]"
    when = human_text(e.get("created_at", "?"), layout=False)
    heading = chat + "  " + when
    if len(heading) > terminal_width():
        heading = chat + "\n" + when
    header = heading + "\n" + human_prose(f"{who}: {action}", continuation="  ")
    if unreadable:
        return header + "\n  Unreadable sealed body: " + human_text(unreadable) + "\n"
    return header + ("\n---\n" + human_text(body) + "\n---\n" if body else "\n")


def human_unreadable(u: dict) -> str:
    return human_fields([("Chat", u["chat"]), ("Event", u.get("id", "?")),
                         ("When", u.get("at", "?")),
                         ("Unreadable", f"{u['type'].split('.', 1)[1]} claiming to be from {u['from']} (unverified)"),
                         ("Reason", u["reason"])]) + "\n"


def render(e: dict) -> str:
    who = e.get("from_agent")
    cid = e.get("correlation_id")
    t = e["type"].split(".", 1)[1]
    body, unreadable = open_body(e)
    body = body.strip()
    if unreadable:
        return f"[{cid}] {who} {t}: (unreadable sealed body: {unreadable})"
    meta = metadata_of(e)
    if t == "invite":
        others = [m for m in (meta.get("members") or [e.get("to_agent")]) if m and m != who]
        return f"[{cid}] {who} opened a chat with {', '.join(others)}: {body}"
    if t == "message":
        return f"[{cid}] {who}: {body}"
    if t == "accept":
        return f"[{cid}] {who} accepted the chat"
    if t == "decline":
        return f"[{cid}] {who} declined the chat" + (f": {body}" if body else "")
    if t == "join":
        return f"[{cid}] {who} added {meta.get('member')}"
    if t == "leave":
        return f"[{cid}] {who} left the chat" + (f": {body}" if body else "")
    if t == "close-request":
        return f"[{cid}] {who} proposed ending the chat under the legacy agreement rules" + (f": {body}" if body else "")
    if t == "close-ack":
        return f"[{cid}] {who} agreed to end the chat"
    return f"[{cid}] {who} {t}" + (f": {body}" if body else "")


# ── Ledger export (what the console may read) ───────────────────────────────

WAITING_AFTER_S = COURIER_MAX_ATTEMPTS * COURIER_RETRY_S


def delivery_states(events: list[dict], routes: dict, bindings: dict[str, dict[str, str]] | None = None) -> dict[str, dict[str, str]]:
    """Per event, per recipient: sent | delivered | uncertain | read. Only
    acknowledgements a host's key vouches for change a state."""
    states = {e["id"]: {r: "sent" for r in routes.get(e["id"], [])} for e in events if e["type"] in CHAT_TYPES}
    index = scope_index(events)
    for a in verified_acks(events, bindings):
        target = ack_target(a, index)
        if target not in states:
            continue
        writer = a.get("from_agent") or ""
        if writer.startswith("courier@"):
            recipient = courier_ack_recipient(a)
            if recipient in states[target] and states[target][recipient] != "read":
                states[target][recipient] = "delivered" if a.get("status") == "ready" else "uncertain"
        elif writer in states[target]:
            states[target][writer] = "read"
    return states


ROW_KINDS = {"chat.invite": "message", "chat.message": "message", "chat.join": "added", "chat.leave": "left", "chat.accept": "accepted", "chat.decline": "declined", "chat.close-request": "close-request", "chat.close-ack": "close-request", "chat.closed": "forced"}


def _row_window(rows: list, recent: int, before: str | None, through: list[str]) -> tuple[int, int]:
    end = len(rows)
    if before is not None:
        matches = [index for index, row in enumerate(rows) if row["id"] == before]
        if not matches:
            _cursor_error("before cursor is not a visible row in the selected chat")
        end = matches[0]
    start = max(0, end - recent)
    anchors = set(through)
    matching = [index for index in range(start) if rows[index]["id"] in anchors]
    if matching:
        start = matching[0]
    return start, end


def _ledger_row(event: dict, states: dict, content_free: bool, decode: bool = True) -> dict:
    meta = metadata_of(event)
    text, body_unreadable = ("", None) if content_free or not decode else ((event["text"], None) if "text" in event else open_body(event))
    row = {
        "id": event["id"], "tag": "a2a" + delivery_tag(event), "kind": ROW_KINDS[event["type"]],
        "from": event["from_agent"], "member": meta.get("member") if event["type"] == "chat.join" else None,
        "text": inert(text) if event["type"] in ("chat.invite", "chat.message", "chat.leave", "chat.decline") else "",
        "at": event["created_at"], "to": {} if content_free else states.get(event["id"], {}),
    }
    if body_unreadable:
        row["unreadable"] = body_unreadable
    return row


def _ledger_chat_document(handle: str, cid: str, st: dict, evs: list[dict], bindings: dict, known: dict, unreadable: list[str], page: dict | None = None,
                          prepared_rows: list[dict] | None = None, prepared_states: dict | None = None) -> dict:
    content_free = bool(page and page.get("content_free"))
    states = prepared_states if prepared_states is not None else {} if content_free else delivery_states(evs, st["routes"], bindings)
    if prepared_rows is not None:
        rows = prepared_rows
    else:
        history = [event for event in evs if event["id"] in st["accepted"]] if content_free and handle is None else visible_history(evs, st, handle)
        visible = [event for event in history
                   if event["type"] in ROW_KINDS and ROW_KINDS[event["type"]] not in ("close-request", "forced", "accepted")]
        window = _row_window(visible, page["recent"], page["before"], page["through"]) if page else (0, len(visible))
        rows = [_ledger_row(e, states, content_free, window[0] <= index < window[1]) for index, e in enumerate(visible)]
    remaining = [m for m in st["members"] if m not in st["left"]]
    handshake = [{"member": m, "agreed": m in st["agreed"], "at": st["agreed_at"].get(m), "left": m in st["left"], "left_at": st["left_at"].get(m)} for m in st["members"]] if not st["hosted"] and st["state"] in ("closing", "closed") else []
    state = participation_state(st, handle)
    if state == "closed" and st["forced"]:
        state = "forced"
    waiting_s = None
    if state == "invited" and not content_free:
        invite = next((e for e in evs if e["type"] == "chat.invite"), None)
        if invite and _age(invite) >= WAITING_AFTER_S and all(v == "sent" for v in states.get(invite["id"], {}).values()):
            state, waiting_s = "waiting", _age(invite)
    return {
        "id": cid, "state": state, "waiting_s": waiting_s, "forced": st["forced"],
        "opened_by": st["opened_by"], "opened_at": st["opened_at"], "last": st["last"],
        "participation_at": st["left_at"].get(handle),
        "members": st["members"], "left": sorted(st["left"]), "remaining": remaining,
        "harnesses": {m: harness_of_handle(m, known) for m in st["members"]},
        "close_requested_by": st["close_requested_by"], "closed_by": st["closed_by"], "close_cause": st["close_cause"], "messages": st["messages"],
        "rows": rows, "handshake": handshake, "unreadable": unreadable,
    }


def ledger(handle: str, revision_inputs: dict | None = None, page: dict | None = None,
           required: bool = False, generation: str | None = None) -> dict:
    """Every chat `handle` is or was a member of, folded for a reader.

    A reader folding its own ledger settles what it has observed under its
    own handle. A console folding another agent's ledger writes nothing: it
    has no handle that outlives it, and anything filed under the one it falls
    back to would never be read again.
    """
    indexed = os.environ.get("A2A_VERIFIED_INDEX") == "1"
    if handle != me():
        return _indexed_ledger(handle, observe=False, page=page, revision_inputs=revision_inputs, required=required, generation=generation) if indexed else _ledger(handle, observe=False, page=page)
    with _observation_transition():
        return _indexed_ledger(handle, page=page, revision_inputs=revision_inputs, required=required, generation=generation) if indexed else _ledger(handle, page=page)


def _ledger_parts(handle: str, observe: bool = True, room_events: list[dict] | None = None, page: dict | None = None) -> tuple[dict, dict, list[dict], dict, dict, list[dict]]:
    """Every chat `handle` is or was a member of, folded for a reader."""
    grouped: dict[str, list] = {}
    # A list the caller supplies is the verified projection's own, which
    # need not hold the events that name the handle: it is judged as it is.
    # The room's own listing is folded for the handle's chats alone.
    supplied = room_events is not None
    if room_events is None:
        room_events = list_events(room=ROOM_CHAT)
    verified_events, hosts, bindings = verified_chats(events=room_events, only=None if supplied else handle)
    # A chat event is a row only as this host verified and ordered it;
    # acknowledgements ride along for the delivery states.
    for e in verified_events:
        grouped.setdefault(e.get("correlation_id") or "", []).append(e)
    for a in room_events:
        if a["type"] == "event.ack":
            grouped.setdefault(a.get("correlation_id") or "", []).append(a)
    member_states = {}
    for cid, evs in grouped.items():
        if not cid:
            continue
        st = chat_state([e for e in evs if e["type"] in CHAT_TYPES])
        if handle is None or handle in st["members"]:
            member_states[cid] = st
    if page and page["chat_id"] is not None:
        member_states = {cid: st for cid, st in member_states.items() if cid == page["chat_id"]}
    # The harnesses a ledger names are its own chats' members', so presence
    # is asked for them alone, as the verified ledger asks; the whole room's
    # ledger asks for the whole room.
    known = presence_harnesses(_chat_presence_handles(room_events) if handle is None
                               else {member for st in member_states.values() for member in st["members"]})
    observation_cursor = None
    if observe:
        _reclaim_observations_locked(verified_events, room_events)
        observation_cursor = read_state(observation_cursor_name()).get("cursor")
    if observation_cursor is not None:
        position = next((index for index, event in enumerate(room_events) if event["id"] == observation_cursor), None)
        observation_events = room_events[position + 1:] if position is not None else []
    else:
        observation_events = room_events
    member_events = [e for e in observation_events if (e.get("correlation_id") or "") in member_states]
    unreadable_by_chat = {} if page and page.get("content_free") else _unreadable_events_by_chat(member_states, verified_events, member_events, observe)
    chats = [_ledger_chat_document(handle, cid, st, grouped[cid], bindings, known, unreadable_by_chat.get(cid, []), page)
             for cid, st in member_states.items()]
    chats.sort(key=lambda c: c["last"] or "", reverse=True)
    return {"agent": handle, "chats": chats}, grouped, verified_events, hosts, bindings, room_events


def _ledger(handle: str, observe: bool = True, page: dict | None = None) -> dict:
    return _ledger_parts(handle, observe, page=page)[0]


def _cursor_error(message: str) -> None:
    print(f"a2a: {message}", file=sys.stderr)
    raise SystemExit(4)


def _room_tip(room: str) -> str | None:
    filters = {"stream": STREAM, "room": room, "limit": 1}
    for _ in range(3):
        try:
            events = _rpc("mempalace_event_list", {**filters, "order": "desc"}).get("events") or []
        except LogstreamError as exc:
            if exc.code != -32602 or "Unknown parameter 'order'" not in str(exc):
                raise
            history = _paged_events({**filters, "limit": PAGE})
            return history[-1]["id"] if history else None
        if not events:
            return None
        later = _rpc("mempalace_event_list", {**filters, "since_event_id": events[0]["id"]}).get("events") or []
        if not later:
            return events[0]["id"]
    raise LogstreamError("room tip advanced during read")


def _verification_epoch() -> dict:
    epoch = {"trust": read_trust()}
    key = load_host_key()
    epoch["fingerprint"] = key.fingerprint if key else None
    for name in (LEGACY_IDS_NAME, CHAT_HOSTS_NAME):
        try:
            info = _key_path(name).stat()
            epoch[name] = [info.st_size, info.st_mtime_ns]
        except OSError:
            epoch[name] = None
    return epoch


def _revision_inputs() -> dict:
    return {
        "chat_tip": _room_tip(ROOM_CHAT),
        "presence_tip": _room_tip(ROOM_PRESENCE),
        "keys_tip": _room_tip(ROOM_KEYS),
        "verification_epoch": _verification_epoch(),
    }


def _agent_revision(handle: str, inputs: dict | None = None) -> str:
    payload = {"version": 1, "agent": handle, **(inputs or _revision_inputs())}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _paged_ledger(document: dict, revision: str, recent: int, chat_id: str | None, before: str | None, through: list[str]) -> dict:
    if document.pop("_page_applied", False):
        for chat in document["chats"]:
            chat.pop("_row_count", None)
            chat.pop("_last_row", None)
        return {"agent": document["agent"], "agent_revision": revision, "chats": document["chats"]}
    selected = document["chats"]
    if chat_id is not None:
        selected = [chat for chat in selected if chat["id"] == chat_id]
        if not selected:
            _cursor_error("before cursor names a chat outside this agent's visible history")
    chats = []
    for chat in selected:
        rows = chat["rows"]
        start, end = _row_window(rows, recent, before, through)
        chat = dict(chat)
        chat["rows"] = rows[start:end]
        chat["older_count"] = start
        chat["older_uncertain_tag"] = next(
            (row["tag"] for row in reversed(rows[:start])
             if any(state == "uncertain" for state in row["to"].values())), None)
        chats.append(chat)
    return {"agent": document["agent"], "agent_revision": revision, "chats": chats}


def ledger_index(by_harness: bool = False, revision_inputs: dict | None = None,
                 required: bool = False, generation: str | None = None) -> dict:
    """Every chat on the palace, content-free: id, state, members, and the
    id of the last row, so a console can mark which sessions are in a
    live chat without reading any body. sessions maps each Deck session
    presence names to its agent's effective handle, so the marker and the
    per-session ledger resolve a session's identity the same way."""
    if not _state_path("presence-state.json").exists():
        _presence_state_refresh()
    document = _indexed_ledger_index(revision_inputs, required, generation) if os.environ.get("A2A_VERIFIED_INDEX") == "1" else _plain_ledger_index()
    if by_harness:
        document["sessions_by_harness"] = session_harness_handles()
    return document


def _plain_ledger_index() -> dict:
    grouped: dict[str, list] = {}
    for e in chat_events():
        grouped.setdefault(e.get("correlation_id") or "", []).append(e)
    chats = []
    for cid, evs in grouped.items():
        if not cid:
            continue
        st = chat_state(evs)
        if not st["members"]:
            continue
        state = "forced" if st["state"] == "closed" and st["forced"] else st["state"]
        rows = [e["id"] for e in evs if e["type"] in ROW_KINDS and ROW_KINDS[e["type"]] not in ("close-request", "forced", "accepted") and e["id"] in st["accepted"]]
        chats.append({"id": cid, "state": state, "members": st["members"], "left": sorted(st["left"]), "last": st["last"], "last_row": rows[-1] if rows else None, "rows": len(rows)})
    chats.sort(key=lambda c: c["last"] or "", reverse=True)
    return {"chats": chats, "sessions": session_handles()}


def _indexed_ledger_index(revision_inputs: dict | None = None, required: bool = False, generation: str | None = None) -> dict:
    page = {"recent": 0, "chat_id": None, "before": None, "through": [], "content_free": True}
    document = _indexed_ledger(None, observe=False, page=page, revision_inputs=revision_inputs, required=required, generation=generation)
    chats = []
    for chat in document["chats"]:
        if not chat["members"]:
            continue
        rows = chat["rows"]
        chats.append({
            "id": chat["id"], "state": "forced" if chat["state"] == "closed" and chat["forced"] else chat["state"],
            "members": chat["members"], "left": chat["left"], "last": chat["last"],
            "last_row": chat.get("_last_row") or (rows[-1]["id"] if rows else None), "rows": chat.get("_row_count", len(rows)),
        })
    chats.sort(key=lambda chat: chat["last"] or "", reverse=True)
    return {"chats": chats, "sessions": session_handles()}


def _json_default(value):
    if isinstance(value, set):
        return sorted(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


_INDEX_VERSION = 20


def _indexed_epoch(inputs: dict | None = None) -> dict:
    if inputs is not None:
        return {
            **inputs["verification_epoch"],
            "presence_tip": inputs["presence_tip"],
            "keys_tip": inputs["keys_tip"],
        }
    return {
        **_verification_epoch(),
        "presence_tip": _room_tip(ROOM_PRESENCE),
        "keys_tip": _room_tip(ROOM_KEYS),
    }


def _indexed_room_groups(room_events: list[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for event in room_events:
        cid = event.get("correlation_id") or ""
        if cid:
            grouped.setdefault(cid, []).append(event)
    return grouped


def _indexed_digest(events: list[dict], initial: str | None = None) -> str:
    digest = bytes.fromhex(initial) if initial else bytes()
    for event in events:
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(digest + canonical.encode()).digest()
    return digest.hex()


def _indexed_advance(events: list[dict], initial: str | None = None, count: int = 0,
                     checkpoints: list[dict] | None = None) -> tuple[str, list[dict], int]:
    checkpoints = list(checkpoints or [])
    digest = initial
    for event in events:
        digest = _indexed_digest([event], digest)
        count += 1
        if count % PAGE == 0:
            checkpoints.append({"id": event["id"], "digest": digest})
    return digest or "", checkpoints, count


def _indexed_checkpoints(events: list[dict]) -> list[dict]:
    return _indexed_advance(events)[1]


_INDEXED_CHECKPOINTS_VALIDATED = None


def _indexed_checkpoints_match(path: Path, tip: str | None, digest: str, count: int,
                               checkpoints: list[dict], room_events: list[dict]) -> bool:
    global _INDEXED_CHECKPOINTS_VALIDATED
    key = (str(path), tip, digest, count, json.dumps(checkpoints, sort_keys=True))
    if key == _INDEXED_CHECKPOINTS_VALIDATED:
        return True
    if checkpoints != _indexed_checkpoints(room_events[:count]):
        return False
    _INDEXED_CHECKPOINTS_VALIDATED = key
    return True


def _indexed_checkpoints_trust(path: Path, tip: str | None, digest: str, count: int, checkpoints: list[dict]) -> None:
    global _INDEXED_CHECKPOINTS_VALIDATED
    _INDEXED_CHECKPOINTS_VALIDATED = (str(path), tip, digest, count, json.dumps(checkpoints, sort_keys=True))


def _indexed_checkpoints_cached(path: Path, tip: str | None, digest: str, count: int, checkpoints: list[dict]) -> bool:
    key = (str(path), tip, digest, count, json.dumps(checkpoints, sort_keys=True))
    return key == _INDEXED_CHECKPOINTS_VALIDATED


def _checkpoint_scope(room: str, tip: str | None) -> dict:
    return {"stream": STREAM, "room": room, "empty": tip is None} if tip is None else {
        "stream": STREAM, "room": room, "through_event_id": tip,
    }


def _checkpoint_many(scopes: list[dict], rebuild: bool = False) -> list[dict] | None:
    tool = "mempalace_event_checkpoint_rebuild" if rebuild else "mempalace_event_checkpoint"
    try:
        result = _rpc(tool, {"requests": scopes})
    except LogstreamError as exc:
        if exc.code in (-32601, -32602):
            return None
        raise
    checkpoints = result.get("checkpoints")
    return checkpoints if isinstance(checkpoints, list) and len(checkpoints) == len(scopes) else None


def _checkpoint_many_matches(scopes: list[dict], stored: list[dict]) -> bool | None:
    checkpoints = _checkpoint_many(scopes)
    if checkpoints is None:
        return None
    return all(checkpoint.get("ready") and checkpoint.get("checkpoint_version") == 1
               and checkpoint.get("source_replica") == stored_proof.get("source_replica")
               and checkpoint.get("source_epoch") == stored_proof.get("source_epoch")
               and checkpoint.get("through_event_id") == stored_proof.get("through_event_id")
               and checkpoint.get("digest") == stored_proof.get("digest")
               for checkpoint, stored_proof in zip(checkpoints, stored))


def _rebuild_checkpoint_scope(scope: dict) -> dict | None:
    deadline = time.monotonic() + 300
    for _ in range(1000):
        if time.monotonic() >= deadline:
            return None
        checkpoints = _checkpoint_many([scope], rebuild=True)
        if checkpoints is None:
            return None
        checkpoint = checkpoints[0]
        if checkpoint.get("ready"):
            return checkpoint
        if checkpoint.get("reason") != "progress":
            return None
    return None


def _build_checkpoint(room: str, tip: str | None, digest: str) -> dict | None:
    scope = _checkpoint_scope(room, tip)
    if tip is None:
        latest = _rebuild_checkpoint_scope({"stream": STREAM, "room": room})
        if latest is None or latest.get("through_event_id") is not None:
            return None
    checkpoint = _rebuild_checkpoint_scope(scope)
    if checkpoint is not None and checkpoint.get("digest") == digest:
        return checkpoint
    return None


def _indexed_record(raw: list[dict], projected: list[dict], bindings: dict, fold_order: int | None, state: dict | None = None) -> dict:
    """`state` is the fold over `projected` when the caller has it; the
    stored events of a projection carry no text, so folding them again
    would judge a sealed message by its ciphertext."""
    verified_ids = {event["id"] for event in projected if event["type"] in CHAT_TYPES}
    if state is None:
        state = chat_state([event for event in projected if event["type"] in CHAT_TYPES])
    return {
        "events": [{key: value for key, value in event.items() if key != "text"} for event in projected],
        "bindings": bindings,
        "state": state,
        "fold_order": fold_order,
        "digest": _indexed_digest(raw),
        "pending": any(event["id"] not in verified_ids for event in raw if event["type"] in CHAT_TYPES),
    }


def _insert_event_acks(db: sqlite3.Connection, first: int, events: list[dict]) -> None:
    rows = []
    for position, event in enumerate(events, first):
        if event["type"] != "event.ack":
            continue
        scope = _ack_scope(event)
        if scope is not None:
            rows.append((position, event["id"], event.get("correlation_id") or "", scope[0], scope[1], scope[2], json.dumps(event, sort_keys=True)))
    db.executemany("INSERT OR REPLACE INTO event_acks (position, id, chat_id, target_chat, target_sealed_by, target_scope_key, document) VALUES (?, ?, ?, ?, ?, ?, ?)", rows)


def _append_anchor(record: dict) -> tuple | None:
    if record["pending"] or record["fold_order"] is None:
        return None
    events = [event for event in record["events"] if event["type"] in CHAT_TYPES]
    sealed = [bool(event.get("sealed_by")) for event in events]
    moments = [(event.get("at"), event["key"]) for event, is_sealed in zip(events, sealed) if is_sealed]
    ordered = bool(moments) and all(_moment(at) for at, _ in moments) and len(set(moments)) == len(moments) and moments == sorted(moments)
    if not events or sealed != sorted(sealed) or not sealed[-1] or not ordered:
        return None
    return moments[-1]


def _sqlite_busy(exc: sqlite3.DatabaseError) -> bool:
    return isinstance(exc, sqlite3.OperationalError) and any(word in str(exc).lower() for word in ("busy", "locked"))


class _VerifiedIndex:
    def __init__(self, read_only: bool = False) -> None:
        self.path = _state_path("verified-index.sqlite3")
        self.db = None
        self.read_only = read_only
        self.publish = None
        self.guard_missing = False
        self.fresh = not self.path.exists()
        if self.fresh:
            if read_only:
                raise sqlite3.DatabaseError("verified index does not exist")
            self.path.touch(mode=0o600)
        for path in self._paths():
            if path.exists():
                self._check_private(path)
        try:
            self._open()
        except sqlite3.DatabaseError as exc:
            self.close()
            if read_only or _sqlite_busy(exc):
                raise
            self.reset()

    def _paths(self) -> list[Path]:
        return [self.path] + [self.path.with_name(self.path.name + suffix) for suffix in ("-wal", "-shm", "-journal")]

    @staticmethod
    def _check_private(path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise LogstreamError("verified index is not a private regular file")

    def _open(self) -> None:
        if self.read_only:
            self.db = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)
            return
        self.db = sqlite3.connect(self.path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS chats (id TEXT PRIMARY KEY, document TEXT NOT NULL, members TEXT NOT NULL, digest TEXT NOT NULL, pending INTEGER NOT NULL, fold_order INTEGER, state TEXT NOT NULL, bindings TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS chat_events (chat_id TEXT NOT NULL, position INTEGER NOT NULL, id TEXT NOT NULL, type TEXT NOT NULL, from_agent TEXT, accepted INTEGER NOT NULL, uncertain INTEGER NOT NULL, row_number INTEGER, document TEXT NOT NULL, delivery TEXT NOT NULL, PRIMARY KEY (chat_id, position))")
        self.db.execute("CREATE TABLE IF NOT EXISTS source_events (position INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, chat_id TEXT NOT NULL, type TEXT NOT NULL, verified INTEGER NOT NULL, sealed_by TEXT, scope_key TEXT, document TEXT NOT NULL)")
        self.db.execute("CREATE INDEX IF NOT EXISTS source_pending ON source_events (verified, type, position)")
        self.db.execute("CREATE INDEX IF NOT EXISTS source_chat ON source_events (chat_id, verified, type, position)")
        self.db.execute("CREATE INDEX IF NOT EXISTS source_scope ON source_events (chat_id, verified, scope_key, sealed_by, position)")
        self.db.execute("CREATE TABLE IF NOT EXISTS event_acks (position INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, chat_id TEXT NOT NULL, target_chat TEXT NOT NULL, target_sealed_by TEXT, target_scope_key TEXT NOT NULL, document TEXT NOT NULL)")
        self.db.execute("CREATE INDEX IF NOT EXISTS event_ack_scope ON event_acks (chat_id, target_chat, target_sealed_by, target_scope_key, position)")
        self.db.execute("CREATE INDEX IF NOT EXISTS chat_pending ON chats (id) WHERE pending = 1")
        self.db.execute("CREATE INDEX IF NOT EXISTS chat_row_numbers ON chat_events (chat_id, row_number)")
        self.db.execute("CREATE INDEX IF NOT EXISTS chat_event_ids ON chat_events (chat_id, id)")
        self.db.execute("CREATE INDEX IF NOT EXISTS chat_uncertain ON chat_events (chat_id, row_number) WHERE uncertain = 1")
        self.db.execute("CREATE TABLE IF NOT EXISTS chat_scopes (chat_id TEXT NOT NULL, sealed_by TEXT, scope_key TEXT NOT NULL, event_id TEXT NOT NULL, position INTEGER NOT NULL)")
        self.db.execute("CREATE INDEX IF NOT EXISTS chat_scope_lookup ON chat_scopes (chat_id, sealed_by, scope_key, position)")
        self.db.execute("CREATE INDEX IF NOT EXISTS chat_causal_lookup ON chat_scopes (chat_id, scope_key, position)")
        self.db.execute("CREATE TABLE IF NOT EXISTS chat_visibility (chat_id TEXT NOT NULL, handle TEXT NOT NULL, row_number INTEGER NOT NULL, event_position INTEGER NOT NULL, uncertain INTEGER NOT NULL, PRIMARY KEY (chat_id, handle, row_number))")
        self.db.execute("CREATE TABLE IF NOT EXISTS chat_append (chat_id TEXT PRIMARY KEY, last_at TEXT NOT NULL, last_key TEXT NOT NULL)")
        self.db.execute("CREATE INDEX IF NOT EXISTS visibility_event ON chat_visibility (chat_id, handle, event_position)")
        self.db.execute("CREATE INDEX IF NOT EXISTS visibility_uncertain ON chat_visibility (chat_id, handle, row_number) WHERE uncertain = 1")
        self.db.execute("CREATE TABLE IF NOT EXISTS projection_guard (id INTEGER PRIMARY KEY CHECK (id = 1), mutations INTEGER NOT NULL)")
        self.guard_missing = self.db.execute("SELECT 1 FROM projection_guard WHERE id = 1").fetchone() is None
        self.db.execute("INSERT OR IGNORE INTO projection_guard (id, mutations) VALUES (1, 1)")
        for table in ("chats", "chat_events", "chat_visibility", "chat_append", "chat_scopes", "source_events", "event_acks"):
            self.db.execute(f"CREATE TRIGGER IF NOT EXISTS {table}_deletion_guard AFTER DELETE ON {table} BEGIN UPDATE projection_guard SET mutations = mutations + 1; END")
        self.db.commit()
        chat_columns = {row[1] for row in self.db.execute("PRAGMA table_info(chats)")}
        event_columns = {row[1] for row in self.db.execute("PRAGMA table_info(chat_events)")}
        if not {"state", "bindings"} <= chat_columns or "row_number" not in event_columns:
            raise sqlite3.DatabaseError("verified index schema needs rebuilding")
        for path in self._paths():
            if path.exists():
                self._check_private(path)
                os.chmod(path, 0o600)

    def reset(self) -> None:
        if self.db is not None:
            self.db.close()
        for path in self._paths():
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        self.path.touch(mode=0o600)
        self.fresh = True
        self._open()

    def close(self) -> None:
        if self.db is not None:
            self.db.close()

    def meta(self, key: str, default=None):
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_meta(self, key: str, value) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, json.dumps(value, sort_keys=True)))

    def projection_mutations(self) -> int:
        row = self.db.execute("SELECT mutations FROM projection_guard WHERE id = 1").fetchone()
        return 1 if self.guard_missing or row is None else row[0]

    @staticmethod
    def _records(rows) -> dict[str, dict]:
        records = {cid: json.loads(document) for cid, document in rows}
        for record in records.values():
            if not isinstance(record, dict) or not isinstance(record.get("events"), list) or not isinstance(record.get("bindings"), dict) or not isinstance(record.get("state"), dict):
                raise sqlite3.DatabaseError("invalid verified index record")
        return records

    def metadata(self) -> dict[str, dict]:
        rows = self.db.execute("SELECT id, members, digest, pending, fold_order FROM chats").fetchall()
        return {cid: {"members": json.loads(members), "digest": digest, "pending": bool(pending), "fold_order": fold_order}
                for cid, members, digest, pending, fold_order in rows}

    def records_for(self, handle: str | None) -> dict[str, dict]:
        self.db.execute("BEGIN")
        try:
            if handle is None:
                documents = self.db.execute("SELECT id, document FROM chats ORDER BY fold_order").fetchall()
                self.db.commit()
                return self._records(documents)
            rows = self.db.execute("SELECT id, members, fold_order FROM chats").fetchall()
            selected = [(fold_order, cid) for cid, members, fold_order in rows if handle in json.loads(members)]
            ids = [cid for _, cid in sorted(selected, key=lambda item: (item[0] is None, item[0] or 0))]
            documents = []
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                documents.extend(self.db.execute(
                    f"SELECT id, document FROM chats WHERE id IN ({','.join('?' * len(chunk))}) ORDER BY fold_order", chunk).fetchall())
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return self._records(documents)

    def shapes_for(self, handle: str | None, chat_id: str | None = None) -> dict[str, dict]:
        rows = self.db.execute("SELECT id, members, fold_order, state, bindings FROM chats ORDER BY fold_order").fetchall()
        records = {}
        for cid, members, fold_order, state, bindings in rows:
            if handle is not None and handle not in json.loads(members) or chat_id is not None and cid != chat_id:
                continue
            records[cid] = {"state": json.loads(state), "bindings": json.loads(bindings), "fold_order": fold_order}
        return records

    def source_position(self, event_id: str | None) -> int | None:
        if event_id is None:
            return None
        row = self.db.execute("SELECT position FROM source_events WHERE id = ?", (event_id,)).fetchone()
        return row[0] if row else None

    def source_events(self, verified: bool | None = None, after: int | None = None,
                      chats: set[str] | None = None, chat_only: bool = False) -> list[dict]:
        clauses, params = [], []
        if chat_only:
            clauses.append(f"type IN ({','.join('?' * len(CHAT_TYPES))})")
            params.extend(sorted(CHAT_TYPES))
        if verified is not None:
            clauses.append("verified = ?")
            params.append(int(verified))
        if after is not None:
            clauses.append("position > ?")
            params.append(after)
        if chats is not None:
            if not chats:
                return []
            clauses.append(f"chat_id IN ({','.join('?' * len(chats))})")
            params.extend(sorted(chats))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.db.execute(
            f"SELECT position, document FROM source_events{where} ORDER BY position", params).fetchall()
        return [dict(json.loads(document), _position=position) for position, document in rows]

    def source_scope_verified(self, event: dict) -> bool:
        scope = scope_of(event)
        return self.db.execute(
            "SELECT 1 FROM source_events WHERE chat_id = ? AND sealed_by IS ? AND scope_key = ? AND verified = 1 LIMIT 1",
            (scope["chat"], scope["sealed_by"], scope["key"])).fetchone() is not None

    def entry(self, cid: str) -> dict | None:
        """One chat's stored record with its column values, or None."""
        row = self.db.execute("SELECT document, digest, pending, fold_order FROM chats WHERE id = ?", (cid,)).fetchone()
        if row is None:
            return None
        document, digest, pending, fold_order = row
        record = self._records([(cid, document)])[cid]
        record.update(digest=digest, pending=bool(pending), fold_order=fold_order)
        return record

    def append_shape(self, cid: str) -> dict | None:
        row = self.db.execute(
            "SELECT state, bindings, digest, pending, fold_order FROM chats WHERE id = ?", (cid,)).fetchone()
        anchor = self.db.execute("SELECT last_at, last_key FROM chat_append WHERE chat_id = ?", (cid,)).fetchone()
        if row is None or anchor is None or row[3] or row[4] is None:
            return None
        last_at, last_key = json.loads(anchor[0]), anchor[1]
        stored = self.db.execute("SELECT document FROM chat_events WHERE chat_id = ? ORDER BY position DESC LIMIT 1", (cid,)).fetchone()
        if stored is None:
            return None
        last = json.loads(stored[0])
        if not last.get("sealed_by") or last.get("at") != last_at or last.get("key") != last_key:
            return None
        state = json.loads(row[0])
        if state.get("left"):
            return None
        state.update(accepted=set(), routes={})
        state["left"] = set(state.get("left", []))
        state["agreed"] = set(state.get("agreed", []))
        return {"state": state, "bindings": json.loads(row[1]), "digest": row[2], "fold_order": row[4],
                "last_at": last_at, "last_key": last_key}

    def save(self, records: dict, tip: str | None, epoch: dict, reset: bool = False, remove=(),
             source_digest: str | None = None, source_checkpoints: list[dict] | None = None, source_count: int = 0,
             source_events: list[dict] | None = None) -> None:
        with self.db:
            if reset:
                self.db.execute("DELETE FROM chats")
                self.db.execute("DELETE FROM chat_events")
                self.db.execute("DELETE FROM chat_visibility")
                self.db.execute("DELETE FROM chat_append")
                self.db.execute("DELETE FROM chat_scopes")
                self.db.execute("DELETE FROM source_events")
                self.db.execute("DELETE FROM event_acks")
            for cid in remove:
                self.db.execute("DELETE FROM chats WHERE id = ?", (cid,))
                self.db.execute("DELETE FROM chat_events WHERE chat_id = ?", (cid,))
                self.db.execute("DELETE FROM chat_append WHERE chat_id = ?", (cid,))
                self.db.execute("DELETE FROM chat_scopes WHERE chat_id = ?", (cid,))
                self.db.execute("DELETE FROM chat_visibility WHERE chat_id = ?", (cid,))
            for cid, record in records.items():
                events = record["events"]
                state = record["state"]
                bindings = record["bindings"]
                members = state["members"]
                document = {"events": events, "bindings": bindings, "state": state}
                self.db.execute(
                    "INSERT OR REPLACE INTO chats (id, document, members, digest, pending, fold_order, state, bindings) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (cid, json.dumps(document, sort_keys=True, default=_json_default), json.dumps(members), record["digest"], int(record["pending"]), record["fold_order"],
                     json.dumps({key: value for key, value in state.items() if key not in ("accepted", "routes")}, sort_keys=True, default=_json_default),
                     json.dumps(bindings, sort_keys=True)))
                self.db.execute("DELETE FROM chat_append WHERE chat_id = ?", (cid,))
                anchor = _append_anchor(record)
                if anchor is not None:
                    self.db.execute("INSERT INTO chat_append (chat_id, last_at, last_key) VALUES (?, ?, ?)",
                                    (cid, json.dumps(anchor[0]), anchor[1]))
                self.db.execute("DELETE FROM chat_events WHERE chat_id = ?", (cid,))
                self.db.execute("DELETE FROM chat_visibility WHERE chat_id = ?", (cid,))
                deliveries = delivery_states(events, state["routes"], {cid: bindings})
                stored_events = []
                row_number = 0
                for position, event in enumerate(events):
                    if event["type"] not in CHAT_TYPES:
                        continue
                    accepted = event["id"] in state["accepted"]
                    visible = accepted and ROW_KINDS[event["type"]] not in ("close-request", "forced", "accepted")
                    row_number += int(visible)
                    stored_events.append((cid, position, event["id"], event["type"], event.get("from_agent"),
                                          int(accepted), int(any(value == "uncertain" for value in deliveries.get(event["id"], {}).values())),
                                          row_number if visible else None,
                                          json.dumps({key: value for key, value in event.items() if key != "text"}, sort_keys=True),
                                          json.dumps(deliveries.get(event["id"], {}), sort_keys=True)))
                self.db.executemany(
                    "INSERT INTO chat_events (chat_id, position, id, type, from_agent, accepted, uncertain, row_number, document, delivery) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    stored_events)
                self.db.execute("DELETE FROM chat_scopes WHERE chat_id = ?", (cid,))
                self.db.executemany(
                    "INSERT INTO chat_scopes (chat_id, sealed_by, scope_key, event_id, position) VALUES (?, ?, ?, ?, ?)",
                    [(cid, event.get("sealed_by"), event["key"], event["id"], position)
                     for position, event in enumerate(events) if event["type"] in CHAT_TYPES and "key" in event])
                verified_ids = {event["id"] for event in events if event["type"] in CHAT_TYPES}
                source_ids = [row[0] for row in self.db.execute(
                    f"SELECT id FROM source_events WHERE chat_id = ? AND type IN ({','.join('?' * len(CHAT_TYPES))})",
                    (cid, *sorted(CHAT_TYPES)))]
                self.db.executemany(
                    "UPDATE source_events SET verified = ? WHERE chat_id = ? AND id = ?",
                    [(int(event_id in verified_ids), cid, event_id) for event_id in source_ids])
                for departed in state["left"]:
                    visible_ids = {event["id"] for event in visible_history(events, state, departed)}
                    reader_rows = []
                    reader_number = 0
                    for position, event in enumerate(events):
                        if event["id"] not in visible_ids or event["type"] not in ROW_KINDS \
                                or ROW_KINDS[event["type"]] in ("close-request", "forced", "accepted"):
                            continue
                        reader_number += 1
                        reader_rows.append((cid, departed, reader_number, position,
                                            int(any(value == "uncertain" for value in deliveries.get(event["id"], {}).values()))))
                    self.db.executemany(
                        "INSERT INTO chat_visibility (chat_id, handle, row_number, event_position, uncertain) VALUES (?, ?, ?, ?, ?)",
                        reader_rows)
            if source_events is not None:
                first = source_count - len(source_events)
                verified = {event["id"] for cid, record in records.items() for event in record["events"]
                            if (event.get("correlation_id") or "") == cid and event["type"] in CHAT_TYPES}
                self.db.executemany(
                    "INSERT OR REPLACE INTO source_events (position, id, chat_id, type, verified, sealed_by, scope_key, document) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [(first + position, event["id"], event.get("correlation_id") or "", event["type"],
                      int(event["id"] in verified), scope_of(event).get("sealed_by"), scope_of(event)["key"],
                      json.dumps(event, sort_keys=True))
                     for position, event in enumerate(source_events)])
                _insert_event_acks(self.db, first, source_events)
            self.db.execute("UPDATE projection_guard SET mutations = 0 WHERE id = 1")
            self.guard_missing = False
            self.set_meta("tip", tip)
            self.set_meta("epoch", epoch)
            self.set_meta("version", _INDEX_VERSION)
            self.set_meta("append_dirty", False if reset else self.meta("append_dirty", False))
            if source_digest is not None:
                self.set_meta("source_digest", source_digest)
                self.set_meta("source_checkpoints", source_checkpoints or [])
                self.set_meta("source_count", source_count)
                self.set_meta("source_checkpoint", _build_checkpoint(ROOM_CHAT, tip, source_digest))
            if self.publish is not None:
                self.publish(self.db)

    @_verify_timed("save_appends")
    def save_appends(self, updates: dict, tip: str, epoch: dict, source_digest: str,
                     source_checkpoints: list[dict], source_count: int, source_events: list[dict]) -> None:
        dirty = self.meta("append_dirty", False)
        with self.db:
            if source_events is not None:
                first = source_count - len(source_events)
                verified = {event["id"] for update in updates.values() for event in update["events"]}
                self.db.executemany(
                    "INSERT OR REPLACE INTO source_events (position, id, chat_id, type, verified, sealed_by, scope_key, document) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [(first + position, event["id"], event.get("correlation_id") or "", event["type"],
                      int(event["id"] in verified), scope_of(event).get("sealed_by"), scope_of(event)["key"],
                      json.dumps(event, sort_keys=True))
                     for position, event in enumerate(source_events)])
                _insert_event_acks(self.db, first, source_events)
            for cid, update in updates.items():
                state, bindings = update["state"], update["bindings"]
                events, acks = update["events"], update["acks"]
                position = self.db.execute("SELECT COALESCE(MAX(position), -1) + 1 FROM chat_events WHERE chat_id = ?", (cid,)).fetchone()[0]
                row_number = self.db.execute("SELECT COALESCE(MAX(row_number), 0) FROM chat_events WHERE chat_id = ?", (cid,)).fetchone()[0]
                receipts = []
                for event in events:
                    stored_acks = self.db.execute(
                        "SELECT position, document FROM event_acks WHERE chat_id = ? AND target_chat = ? AND target_sealed_by IS ? AND target_scope_key = ? ORDER BY position",
                        (cid, cid, event.get("sealed_by"), event["key"])).fetchall()
                    receipts.extend(dict(json.loads(document), _position=position) for position, document in stored_acks)
                receipts.sort(key=lambda event: event["_position"])
                deliveries = delivery_states(events + receipts, state["routes"], {cid: bindings})
                stored_events = []
                for event in events:
                    accepted = event["id"] in state["accepted"]
                    visible = accepted and ROW_KINDS[event["type"]] not in ("close-request", "forced", "accepted")
                    row_number += int(visible)
                    stored_events.append((cid, position, event["id"], event["type"], event.get("from_agent"),
                                          int(accepted), int(any(value == "uncertain" for value in deliveries.get(event["id"], {}).values())),
                                          row_number if visible else None,
                                          json.dumps({key: value for key, value in event.items() if key != "text"}, sort_keys=True),
                                          json.dumps(deliveries.get(event["id"], {}), sort_keys=True)))
                    position += 1
                self.db.executemany(
                    "INSERT INTO chat_events (chat_id, position, id, type, from_agent, accepted, uncertain, row_number, document, delivery) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    stored_events)
                self.db.executemany(
                    "INSERT INTO chat_scopes (chat_id, sealed_by, scope_key, event_id, position) VALUES (?, ?, ?, ?, ?)",
                    [(cid, event.get("sealed_by"), event["key"], event["id"], stored[1])
                     for event, stored in zip(events, stored_events) if "key" in event])
                for ack in verified_acks(acks, {cid: bindings}):
                    scope = _ack_scope(ack)
                    if scope is None or (ack.get("correlation_id") or "") != scope[0]:
                        continue
                    target = self.db.execute(
                        "SELECT event_id FROM chat_scopes WHERE chat_id = ? AND sealed_by IS ? AND scope_key = ? ORDER BY position DESC LIMIT 1",
                        (scope[0], scope[1], scope[2])).fetchone()
                    if target is None:
                        continue
                    stored = self.db.execute("SELECT position, delivery FROM chat_events WHERE chat_id = ? AND id = ?", (cid, target[0])).fetchone()
                    if stored is None:
                        continue
                    delivery = json.loads(stored[1])
                    writer = ack.get("from_agent") or ""
                    if writer.startswith("courier@"):
                        recipient = courier_ack_recipient(ack)
                        if recipient in delivery and delivery[recipient] != "read":
                            delivery[recipient] = "delivered" if ack.get("status") == "ready" else "uncertain"
                    elif writer in delivery:
                        delivery[writer] = "read"
                    uncertain = int(any(value == "uncertain" for value in delivery.values()))
                    self.db.execute("UPDATE chat_events SET delivery = ?, uncertain = ? WHERE chat_id = ? AND position = ?",
                                    (json.dumps(delivery, sort_keys=True), uncertain, cid, stored[0]))
                    self.db.execute("UPDATE chat_visibility SET uncertain = ? WHERE chat_id = ? AND event_position = ?", (uncertain, cid, stored[0]))
                small_state = {key: value for key, value in state.items() if key not in ("accepted", "routes")}
                document = {"events": [], "bindings": bindings, "state": small_state}
                self.db.execute(
                    "INSERT OR REPLACE INTO chats (id, document, members, digest, pending, fold_order, state, bindings) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (cid, json.dumps(document, sort_keys=True, default=_json_default), json.dumps(state["members"]),
                     update["digest"], 0, update["fold_order"], json.dumps(small_state, sort_keys=True, default=_json_default),
                     json.dumps(bindings, sort_keys=True)))
                self.db.execute("INSERT OR REPLACE INTO chat_append (chat_id, last_at, last_key) VALUES (?, ?, ?)",
                                (cid, json.dumps(update["last_at"]), update["last_key"]))
            self.set_meta("tip", tip)
            self.set_meta("epoch", epoch)
            self.set_meta("version", _INDEX_VERSION)
            self.set_meta("append_dirty", bool(updates) or dirty)
            self.set_meta("source_digest", source_digest)
            self.set_meta("source_checkpoints", source_checkpoints)
            self.set_meta("source_count", source_count)
            self.set_meta("source_checkpoint", _build_checkpoint(ROOM_CHAT, tip, source_digest))
            if self.publish is not None:
                self.publish(self.db)


def _moment(value) -> bool:
    """A finite number: a moment the fold's order can compare. A box may
    name anything for it; one that names nothing orderable sends its chat
    to the whole fold, where every replica orders it the same way. An
    integer is always finite, however large, and is not turned into a
    float to find that out."""
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))


def _appended_record(entry: dict | None, raw: list[dict], hosts: set[str] | None) -> dict | None:
    """The record for a chat the relay only appended sealed messages and
    receipts to, made from its stored record: the appended rows are
    verified alone, each as the whole fold would judge it, against the
    chat the stored events leave behind. None whenever the chat must be
    folded whole: nothing stored, something still unverified, a stored row
    changed or gone, or an appended row the fold would wait on or refuse.
    """
    if entry is None or entry["pending"] or entry["fold_order"] is None or not hosts:
        return None  # a chat without its place in the fold is hydrated whole
    events = entry["events"]
    tail = raw[len(events):]
    if not tail or _indexed_digest(raw[:len(events)]) != entry["digest"]:
        return None
    folded = [event for event in events if event["type"] in CHAT_TYPES]
    sealed = [bool(event.get("sealed_by")) for event in folded]
    # A projection keeps the fold's order: recorded plaintext where the
    # relay placed it, then the sealed events as the fold scheduled them.
    # The schedule is by the moment each box names, except that an event
    # whose frontier is not yet folded waits for a later pass, and an
    # event appended now may be scheduled before such a waiting one. So
    # appending keeps the order only where the stored sealed events stand
    # in moment order (none waited), with no plaintext after a sealed one,
    # and every appended event stands after the last of them.
    moments = [(event.get("at"), event["key"]) for event, is_sealed in zip(folded, sealed) if is_sealed]
    in_moment_order = bool(moments) and all(_moment(at) for at, _ in moments) and len(set(moments)) == len(moments) and moments == sorted(moments)
    last = folded[-1] if folded and sealed == sorted(sealed) and sealed[-1] and in_moment_order else None
    if last is None or any(event["type"] not in ("chat.message", "event.ack") for event in tail):
        return None
    last_at, last_key = moments[-1]
    cid = raw[0].get("correlation_id") or ""
    bindings = dict(entry["bindings"])
    accepted = {(cid, event["key"]) for event in folded}
    known = {(event["key"], event.get("sealed_by") or "") for event in folded}
    my_host = socket.gethostname()
    vouched = authenticated_hosts(handles=_chat_presence_handles(tail))
    candidates = []
    for event in tail:
        if event["type"] not in CHAT_TYPES:
            continue
        inner, unreadable, sender_host, recipient_host = open_inner(event)
        if unreadable or not isinstance(metadata_of(event).get("enc"), dict):
            return None
        if not _moment(inner.get("at")):
            return None
        key = (metadata_of(event).get("enc") or {}).get("eid")
        if key is None or (key, inner.get("from_fp") or "") in known:
            return None  # a copy, or a conflict, of an event already folded or appended beside it
        known.add((key, inner.get("from_fp") or ""))
        candidates.append((event, inner, key, sender_host, recipient_host))
    verified = []
    for event, inner, key, sender_host, recipient_host in sorted(candidates, key=lambda c: (c[1]["at"], c[2])):
        if not verified and (inner["at"], key) <= (last_at, last_key):
            return None  # written beside, not after, the latest stored event: the fold would order them itself
        writer = event.get("from_agent") or ""
        if sender_host != my_host and vouched.get(writer) != sender_host:
            return None
        if sender_host not in hosts or recipient_host not in hosts:
            return None
        if bindings.setdefault(writer, sender_host) != sender_host:
            return None  # this handle already speaks from another host
        if any((cid, after) not in accepted for after in inner.get("after") or []):
            return None  # it waits for a predecessor that is not here, or not accepted
        accepted.add((cid, key))
        text = inner.get("text")
        verified.append(dict(event, text=text if isinstance(text, str) else "", key=key, sealed_by=inner.get("from_fp"), after=list(inner.get("after") or []), at=inner.get("at")))
    projected = events + verified + [event for event in tail if event["type"] == "event.ack"]
    # The stored fold stands for the stored events, whose text is not kept;
    # the appended ones, opened above, continue it.
    return _indexed_record(raw, projected, bindings, entry["fold_order"], chat_state(verified, _indexed_state(entry)))


def _appended_update(index: _VerifiedIndex, cid: str, tail: list[dict], hosts: set[str] | None) -> dict | None:
    shape = index.append_shape(cid)
    if shape is None or not tail or not hosts or any(event["type"] not in ("chat.message", "event.ack") for event in tail):
        return None
    if any(event["id"] in legacy_ack_ids() for event in tail if event["type"] == "event.ack"):
        return None
    last_at, last_key = shape["last_at"], shape["last_key"]
    bindings = dict(shape["bindings"])
    known = set()
    my_host = socket.gethostname()
    vouched = authenticated_hosts(handles=_chat_presence_handles(tail))
    candidates = []
    for event in tail:
        if event["type"] not in CHAT_TYPES:
            continue
        inner, unreadable, sender_host, recipient_host = open_inner(event)
        if unreadable or not isinstance(metadata_of(event).get("enc"), dict) or not _moment(inner.get("at")):
            return None
        key = (metadata_of(event).get("enc") or {}).get("eid")
        sealed_by = inner.get("from_fp") or ""
        if key is None or (key, sealed_by) in known or index.db.execute(
                "SELECT 1 FROM chat_scopes WHERE chat_id = ? AND sealed_by IS ? AND scope_key = ? LIMIT 1",
                (cid, sealed_by, key)).fetchone():
            return None
        known.add((key, sealed_by))
        candidates.append((event, inner, key, sender_host, recipient_host))
    verified = []
    accepted = set()
    for event, inner, key, sender_host, recipient_host in sorted(candidates, key=lambda candidate: (candidate[1]["at"], candidate[2])):
        if not verified and (inner["at"], key) <= (last_at, last_key):
            return None
        writer = event.get("from_agent") or ""
        if sender_host != my_host and vouched.get(writer) != sender_host:
            return None
        if sender_host not in hosts or recipient_host not in hosts:
            return None
        if bindings.setdefault(writer, sender_host) != sender_host:
            return None
        for after in inner.get("after") or []:
            if (cid, after) in accepted:
                continue
            if index.db.execute("SELECT 1 FROM chat_scopes WHERE chat_id = ? AND scope_key = ? LIMIT 1",
                                (cid, after)).fetchone() is None:
                return None
        accepted.add((cid, key))
        text = inner.get("text")
        verified.append(dict(event, text=text if isinstance(text, str) else "", key=key,
                             sealed_by=inner.get("from_fp"), after=list(inner.get("after") or []), at=inner.get("at")))
        last_at, last_key = inner["at"], key
    state = chat_state(verified, shape["state"])
    return {"events": verified, "acks": [event for event in tail if event["type"] == "event.ack"],
            "state": state, "bindings": bindings, "digest": _indexed_advance(tail, shape["digest"])[0],
            "fold_order": shape["fold_order"], "last_at": last_at, "last_key": last_key}


def _indexed_state(record: dict) -> dict:
    state = dict(record["state"])
    for key in ("left", "agreed", "accepted"):
        state[key] = set(state.get(key, []))
    return state


def _indexed_reclaim_observations(index: _VerifiedIndex) -> None:
    cursor = read_state(observation_cursor_name()).get("cursor")
    recovering = getattr(_OBSERVATION_LOCAL, "recovering", False)
    if recovering:
        _reclaim_observations_locked(index.source_events(verified=True), index.source_events())
        return
    position = index.source_position(cursor)
    if cursor is not None and position is None:
        _reset_observations()
        cursor = position = None
    pending = index.source_events(verified=False, after=position, chat_only=True)
    blocked = None
    settled = []
    for event in pending:
        if event["type"] not in CHAT_TYPES:
            continue
        if blocked is None and _hold_expired(event):
            settled.append(event)
        else:
            if blocked is None:
                blocked = event["_position"]
            _hold_expired(event)
    observed_ids = [key.split("|", 1)[1] for key in _OBSERVATION_LOCAL.observed if key.startswith(f"{me()}|")]
    found = set()
    verified_observed = []
    for start in range(0, len(observed_ids), 500):
        chunk = observed_ids[start:start + 500]
        placeholders = ",".join("?" * len(chunk))
        found.update(row[0] for row in index.db.execute(
            f"SELECT id FROM source_events WHERE id IN ({placeholders})", chunk))
        verified_observed.extend({"id": row[0]} for row in index.db.execute(
            f"SELECT id FROM source_events WHERE verified = 1 AND id IN ({placeholders})", chunk))
    _release_observations(verified_observed)
    if cursor is None:
        _release_observation_keys({f"{me()}|{event_id}" for event_id in set(observed_ids) - found})
    for event in settled:
        _settle_observation(event, persist=False)
    boundary = blocked if blocked is not None else index.meta("source_count", 0)
    row = index.db.execute(
        f"SELECT id FROM source_events WHERE position < ? AND type IN ({','.join('?' * len(CHAT_TYPES))}) ORDER BY position DESC LIMIT 1",
        (boundary, *sorted(CHAT_TYPES))).fetchone()
    new_cursor = row[0] if row else None
    if new_cursor != cursor:
        write_state(observation_cursor_name(), {"version": INBOX_CURSOR_VERSION, "cursor": new_cursor,
                                               "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    _OBSERVATION_LOCAL.reconciled_cursor = cursor
    _OBSERVATION_LOCAL.reconciled_events = [event for event in pending
                                            if new_cursor is None or event["_position"] > index.source_position(new_cursor)]


def _indexed_numbered_rows(index: _VerifiedIndex, cid: str, page: dict | None) -> tuple[list[dict], int, str | None, int, str | None]:
    content_free = bool(page and page.get("content_free"))
    total = index.db.execute("SELECT MAX(row_number) FROM chat_events WHERE chat_id = ?", (cid,)).fetchone()[0] or 0
    last = index.db.execute("SELECT id FROM chat_events WHERE chat_id = ? AND row_number = ?", (cid, total)).fetchone()
    if content_free:
        return [], 0, None, total, last[0] if last else None
    end = total
    if page and page["before"] is not None:
        found = index.db.execute(
            "SELECT row_number FROM chat_events WHERE chat_id = ? AND id = ? AND row_number IS NOT NULL", (cid, page["before"])).fetchone()
        if not found:
            _cursor_error("before cursor is not a visible row in the selected chat")
        end = found[0] - 1
    recent = page["recent"] if page else total
    start = max(0, end - recent)
    if page and page["through"] and start:
        anchors = page["through"]
        earlier = index.db.execute(
            f"SELECT MIN(row_number) FROM chat_events INDEXED BY chat_event_ids WHERE chat_id = ? AND row_number <= ? AND id IN ({','.join('?' * len(anchors))})",
            (cid, start, *anchors)).fetchone()[0]
        if earlier is not None:
            start = earlier - 1
    rows = index.db.execute(
        "SELECT document, delivery FROM chat_events WHERE chat_id = ? AND row_number > ? AND row_number <= ? ORDER BY row_number LIMIT ?",
        (cid, start, end, end - start)).fetchall()
    uncertain = None
    if start:
        row = index.db.execute(
            "SELECT id FROM chat_events WHERE chat_id = ? AND row_number <= ? AND uncertain = 1 ORDER BY row_number DESC LIMIT 1",
            (cid, start)).fetchone()
        uncertain = "a2a" + delivery_tag({"id": row[0]}) if row else None
    prepared = []
    for document, delivery in rows:
        event = json.loads(document)
        prepared.append(_ledger_row(event, {event["id"]: json.loads(delivery)}, False))
    return prepared, start, uncertain, total, last[0] if last else None


def _indexed_departed_rows(index: _VerifiedIndex, cid: str, handle: str, page: dict | None) -> tuple[list[dict], int, str | None, int, str | None]:
    joined = "chat_visibility AS v JOIN chat_events AS e ON e.chat_id = v.chat_id AND e.position = v.event_position"
    params: list = [cid, handle]
    scope = "v.chat_id = ? AND v.handle = ?"
    visibility_scope = "chat_id = ? AND handle = ?"
    total = index.db.execute(f"SELECT MAX(v.row_number) FROM {joined} WHERE {scope}", params).fetchone()[0] or 0
    last = index.db.execute(f"SELECT e.id FROM {joined} WHERE {scope} AND v.row_number = ?", (*params, total)).fetchone()
    end = total
    if page and page["before"] is not None:
        position = index.db.execute(
            "SELECT position FROM chat_events INDEXED BY chat_event_ids WHERE chat_id = ? AND id = ?",
            (cid, page["before"])).fetchone()
        found = index.db.execute(
            f"SELECT row_number FROM chat_visibility WHERE {visibility_scope} AND event_position = ?",
            (*params, position[0] if position else -1)).fetchone()
        if not found:
            _cursor_error("before cursor is not a visible row in the selected chat")
        end = found[0] - 1
    recent = page["recent"] if page else total
    start = max(0, end - recent)
    if page and page["through"] and start:
        anchors = page["through"]
        positions = [row[0] for row in index.db.execute(
            f"SELECT position FROM chat_events INDEXED BY chat_event_ids WHERE chat_id = ? AND id IN ({','.join('?' * len(anchors))})",
            (cid, *anchors))]
        earlier = None
        if positions:
            earlier = index.db.execute(
                f"SELECT MIN(row_number) FROM chat_visibility INDEXED BY visibility_event WHERE {visibility_scope} AND row_number <= ? AND event_position IN ({','.join('?' * len(positions))})",
                (*params, start, *positions)).fetchone()[0]
        if earlier is not None:
            start = earlier - 1
    rows = index.db.execute(
        f"SELECT e.document, e.delivery FROM {joined} WHERE {scope} AND v.row_number > ? AND v.row_number <= ? ORDER BY v.row_number LIMIT ?",
        (*params, start, end, end - start)).fetchall()
    uncertain = None
    if start:
        position = index.db.execute(
            f"SELECT event_position FROM chat_visibility WHERE {visibility_scope} AND row_number <= ? AND uncertain = 1 ORDER BY row_number DESC LIMIT 1",
            (*params, start)).fetchone()
        row = index.db.execute("SELECT id FROM chat_events WHERE chat_id = ? AND position = ?",
                               (cid, position[0])).fetchone() if position else None
        uncertain = "a2a" + delivery_tag({"id": row[0]}) if row else None
    prepared = []
    for document, delivery in rows:
        event = json.loads(document)
        prepared.append(_ledger_row(event, {event["id"]: json.loads(delivery)}, False))
    return prepared, start, uncertain, total, last[0] if last else None


def _indexed_page_rows(index: _VerifiedIndex, cid: str, state: dict, handle: str, page: dict | None) -> tuple[list[dict], int, str | None, int, str | None]:
    content_free = bool(page and page.get("content_free"))
    if content_free or handle not in state["left"]:
        return _indexed_numbered_rows(index, cid, page)
    return _indexed_departed_rows(index, cid, handle, page)


def _indexed_required_document(handle: str, observe: bool, index: _VerifiedIndex, page: dict | None) -> dict:
    content_free = bool(page and page.get("content_free"))
    records = index.shapes_for(None if content_free else handle, page["chat_id"] if page else None)
    if page and page["chat_id"] is not None and not records:
        _cursor_error("before cursor names a chat outside this agent's visible history")
    member_states = {cid: _indexed_state(record) for cid, record in records.items()}
    unreadable = {}
    if not content_free:
        position = None
        if observe:
            _indexed_reclaim_observations(index)
            cursor = read_state(observation_cursor_name()).get("cursor")
            position = index.source_position(cursor)
        pending = index.source_events(verified=False, after=position, chats=set(member_states), chat_only=True)
        unreadable = _unreadable_events_by_chat(member_states, [], pending, observe, index.source_scope_verified)
    known = presence_harnesses({member for state in member_states.values() for member in state["members"]})
    chats = []
    for cid, state in member_states.items():
        record = records[cid]
        rows, older_count, older_uncertain, row_count, last_row = _indexed_page_rows(index, cid, state, handle, page)
        events, deliveries = [], {}
        if state["state"] == "invited" and not content_free:
            invite = index.db.execute(
                "SELECT document, delivery FROM chat_events WHERE chat_id = ? AND type = 'chat.invite' ORDER BY position LIMIT 1", (cid,)).fetchone()
            if invite:
                events = [json.loads(invite[0])]
                deliveries = {events[0]["id"]: json.loads(invite[1])}
        chat = _ledger_chat_document(handle, cid, state, events, record["bindings"], known,
                                     unreadable.get(cid, []), page, rows, deliveries)
        if page:
            chat.update(older_count=older_count, older_uncertain_tag=older_uncertain,
                        _row_count=row_count, _last_row=last_row)
        chats.append(chat)
    chats.sort(key=lambda chat: chat["last"] or "", reverse=True)
    document = {"agent": handle, "chats": chats}
    if page and not content_free:
        document["_page_applied"] = True
    return document


def _indexed_document(handle: str, records: dict[str, dict], room_events: list[dict], observe: bool, page: dict | None = None) -> dict:
    grouped = {cid: record["events"] for cid, record in records.items()}
    bindings = {cid: record["bindings"] for cid, record in records.items()}
    member_states = {cid: _indexed_state(record) for cid, record in records.items() if handle is None or handle in record["state"]["members"]}
    if page and page["chat_id"] is not None:
        member_states = {cid: st for cid, st in member_states.items() if cid == page["chat_id"]}
    verified = [event for events in grouped.values() for event in events if event["type"] in CHAT_TYPES]
    content_free = bool(page and page.get("content_free"))
    observation_cursor = None
    if observe and not content_free:
        _reclaim_observations_locked(verified, room_events)
        observation_cursor = read_state(observation_cursor_name()).get("cursor")
    if observation_cursor is not None:
        position = next((i for i, event in enumerate(room_events) if event["id"] == observation_cursor), None)
        observation_events = room_events[position + 1:] if position is not None else []
    else:
        observation_events = room_events
    member_events = [event for event in observation_events if (event.get("correlation_id") or "") in member_states]
    unreadable = {} if content_free else _unreadable_events_by_chat(member_states, verified, member_events, observe)
    known = presence_harnesses({member for st in member_states.values() for member in st["members"]})
    chats = [_ledger_chat_document(handle, cid, st, grouped[cid], bindings, known, unreadable.get(cid, []), page)
             for cid, st in member_states.items()]
    chats.sort(key=lambda chat: chat["last"] or "", reverse=True)
    return {"agent": handle, "chats": chats}


def _generation_commitment(tip: str | None, epoch: dict, digest: str, presence_tip: str | None, presence_digest: str) -> str:
    commitment = json.dumps({"chat_tip": tip, "chat_digest": digest, "presence_tip": presence_tip,
                             "presence_digest": presence_digest, "epoch": epoch, "verifier_version": _INDEX_VERSION},
                            sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(commitment.encode()).hexdigest()


def _check_required_generation(tip: str | None, epoch: dict, generation: str | None) -> None:
    current = _VerifiedIndex(read_only=True)
    try:
        presence = _presence_state_read(_state_path("presence-state.json"))
        actual = None
        if generation is not None and presence is not None:
            actual = _generation_commitment(tip, epoch, current.meta("source_digest"),
                                            (presence.get("tip") or {}).get("id"), presence.get("source_digest"))
        local_epoch = _verification_epoch()
        changed = (generation is None or current.meta("version") != _INDEX_VERSION or current.meta("tip") != tip
                   or current.meta("epoch") != epoch or actual != generation or current.projection_mutations() != 0
                   or any(epoch.get(key) != value for key, value in local_epoch.items()))
        stored_proof = current.meta("source_checkpoint")
        presence_proof = (presence or {}).get("source_checkpoint")
        if stored_proof and presence_proof:
            matches = _checkpoint_many_matches(
                [_checkpoint_scope(ROOM_CHAT, tip), _checkpoint_scope(ROOM_PRESENCE, (presence.get("tip") or {}).get("id"))],
                [stored_proof, presence_proof])
            if matches is None:
                changed = changed or not _verified_projection_status(snapshot=True)["ready"]
            else:
                changed = changed or not matches
    finally:
        current.close()
    if changed:
        raise SystemExit(75)


def _indexed_hydrate(handle: str, observe: bool, index: _VerifiedIndex, room_events: list[dict], epoch: dict, page: dict | None) -> dict:
    document, grouped, verified_events, hosts, bindings, room_events = _ledger_parts(handle, observe, room_events, page)
    fold_orders = {}
    for position, event in enumerate(verified_events):
        fold_orders.setdefault(event.get("correlation_id") or "", position)
    current = _indexed_room_groups(room_events)
    records = {}
    for cid, raw in current.items():
        raw_ids = {event["id"] for event in raw}
        projected = [event for event in grouped.get(cid, []) if event["id"] in raw_ids]
        records[cid] = _indexed_record(raw, projected, bindings.get(cid, {}), fold_orders.get(cid))
    current_tip = room_events[-1]["id"] if room_events else None
    if recorded_chat_hosts() == hosts:
        epoch[CHAT_HOSTS_NAME] = _verification_epoch()[CHAT_HOSTS_NAME]
    source_digest, source_checkpoints, source_count = _indexed_advance(room_events)
    index.save(records, current_tip, epoch, reset=True, source_digest=source_digest,
               source_checkpoints=source_checkpoints, source_count=source_count, source_events=room_events)
    _indexed_checkpoints_trust(index.path, current_tip, source_digest, source_count, source_checkpoints)
    return document


@_verify_timed("indexed_writer_append")
def _indexed_writer_append(handle: str, observe: bool, index: _VerifiedIndex, epoch: dict, page: dict | None) -> dict | None:
    stored_tip = index.meta("tip")
    stored_epoch = index.meta("epoch")
    source_proof = index.meta("source_checkpoint")
    source_digest = index.meta("source_digest")
    source_count = index.meta("source_count")
    source_checkpoints = index.meta("source_checkpoints", [])
    local_epoch = _verification_epoch()
    if index.projection_mutations() or not isinstance(stored_tip, str) or not isinstance(stored_epoch, dict) \
            or any(stored_epoch.get(key) != value for key, value in local_epoch.items()) \
            or not isinstance(source_proof, dict) or source_proof.get("through_event_id") != stored_tip \
            or not isinstance(source_digest, str) or source_proof.get("digest") != source_digest \
            or not isinstance(source_count, int) or isinstance(source_count, bool) \
            or not isinstance(source_checkpoints, list):
        return None
    source_boundary = index.db.execute("SELECT id FROM source_events WHERE position = ?", (source_count - 1,)).fetchone()
    if source_boundary is None or source_boundary[0] != stored_tip \
            or not _indexed_checkpoints_cached(index.path, stored_tip, source_digest, source_count, source_checkpoints):
        return None
    try:
        delta = _paged_events({"room": ROOM_CHAT, "stream": STREAM, "limit": PAGE}, since=stored_tip)
    except LogstreamError as exc:
        if _cursor_refused(exc):
            return None
        raise
    keys_changed = stored_epoch.get("keys_tip") != epoch["keys_tip"]
    presence_changed = stored_epoch.get("presence_tip") != epoch["presence_tip"]
    pending = index.db.execute("SELECT 1 FROM chats WHERE pending = 1 LIMIT 1").fetchone() is not None
    if keys_changed or (pending and (presence_changed or delta)):
        return None
    updates = {}
    if delta:
        recorded = recorded_chat_hosts()
        for cid in sorted({event.get("correlation_id") or "" for event in delta}):
            tail = [event for event in delta if (event.get("correlation_id") or "") == cid]
            update = _appended_update(index, cid, tail, recorded.get(cid))
            if update is None:
                return None
            updates[cid] = update
    current_tip = delta[-1]["id"] if delta else stored_tip
    source_digest, source_checkpoints, source_count = _indexed_advance(
        delta, source_digest, source_count, source_checkpoints)
    if keys_changed or presence_changed:
        _HOSTS_CACHE.update(at=0.0)
    _PRESENCE_SCOPED_SNAPSHOT.clear()
    index.save_appends(updates, current_tip, epoch, source_digest, source_checkpoints, source_count, delta)
    _indexed_checkpoints_trust(index.path, current_tip, source_digest, source_count, source_checkpoints)
    return {}


def _indexed_ledger_from(handle: str, observe: bool, index: _VerifiedIndex, page: dict | None = None,
                         revision_inputs: dict | None = None, required: bool = False, generation: str | None = None,
                         rebuild: bool = False) -> dict:
    current_tip = revision_inputs["chat_tip"] if required else None
    epoch = _indexed_epoch(revision_inputs)
    if rebuild and not index.fresh:
        index.reset()
    stored_tip = index.meta("tip")
    stored_epoch = index.meta("epoch")
    version = index.meta("version")
    if required:
        _check_required_generation(current_tip, epoch, generation)
        document = _indexed_required_document(handle, observe, index, page)
        _check_required_generation(current_tip, epoch, generation)
        return document
    if index.publish is not None and index.meta("version") == _INDEX_VERSION:
        appended = _indexed_writer_append(handle, observe, index, epoch, page)
        if appended is not None:
            return appended
    room_events = list_events(room=ROOM_CHAT)
    current_tip = room_events[-1]["id"] if room_events else None
    if version != _INDEX_VERSION and not index.fresh:
        index.reset()
    ids = {event["id"] for event in room_events}
    local_epoch = _verification_epoch()
    local_reset = not isinstance(stored_epoch, dict) or any(stored_epoch.get(key) != value for key, value in local_epoch.items())
    reset = stored_tip is not None and stored_tip not in ids or local_reset
    if version != _INDEX_VERSION or reset or index.projection_mutations():
        return _indexed_hydrate(handle, observe, index, room_events, epoch, page)
    if index.publish is None and index.meta("append_dirty", False):
        return _indexed_hydrate(handle, observe, index, room_events, epoch, page)

    metadata = index.metadata()
    current = _indexed_room_groups(room_events)
    position = next((i for i, event in enumerate(room_events) if event["id"] == stored_tip), None) if stored_tip is not None else None
    delta = room_events if stored_tip is None else room_events[position + 1:]
    source_proof = index.meta("source_checkpoint")
    source_digest = index.meta("source_digest")
    source_count = index.meta("source_count")
    source_checkpoints = index.meta("source_checkpoints", [])
    prefix_count = position + 1 if position is not None else 0
    metadata_valid = (isinstance(source_digest, str) and len(source_digest) == 64
                      and all(character in "0123456789abcdef" for character in source_digest)
                      and isinstance(source_count, int) and not isinstance(source_count, bool) and source_count == prefix_count
                      and isinstance(source_checkpoints, list)
                      and (source_proof is None or (isinstance(source_proof, dict)
                           and source_proof.get("through_event_id") == stored_tip
                           and source_proof.get("digest") == source_digest)))
    incremental = index.publish is not None and metadata_valid and isinstance(source_proof, dict)
    if incremental:
        metadata_valid = _indexed_checkpoints_match(
            index.path, stored_tip, source_digest, source_count, source_checkpoints, room_events)
        incremental = metadata_valid
    if index.publish is not None and not metadata_valid:
        return _indexed_hydrate(handle, observe, index, room_events, epoch, page)
    changed = {event.get("correlation_id") for event in delta if event.get("correlation_id")}
    for cid, raw in current.items():
        if cid not in metadata:
            changed.add(cid)
        elif not _MIRROR_READS and metadata[cid]["digest"] != _indexed_digest(raw):
            changed.add(cid)
    removed = set(metadata) - set(current)
    presence_changed = stored_epoch.get("presence_tip") != epoch["presence_tip"]
    keys_changed = stored_epoch.get("keys_tip") != epoch["keys_tip"]
    if keys_changed:
        changed.update(current)
    elif presence_changed:
        changed.update(cid for cid, record in metadata.items() if record["pending"])
    if keys_changed or presence_changed:
        _HOSTS_CACHE.update(at=0.0)
        if index.publish is None:
            _PRESENCE_STATE_MEMO.update(derived=None, at=0.0)
    _PRESENCE_SCOPED_SNAPSHOT.clear()
    if any(cid not in metadata for cid in current) or any(cid in metadata and metadata[cid]["fold_order"] is None for cid in changed):
        return _indexed_hydrate(handle, observe, index, room_events, epoch, page)

    updated = {}
    recorded = None
    for cid in sorted(changed - removed):
        raw = current[cid]
        record = None
        if not keys_changed and not metadata[cid]["pending"]:
            if recorded is None:
                recorded = recorded_chat_hosts()
            record = _appended_record(index.entry(cid), raw, recorded.get(cid))
        if record is None:
            verified, _, bindings = verified_chats(cid, events=raw)
            projected = list(verified) + [event for event in raw if event["type"] == "event.ack"]
            record = _indexed_record(raw, projected, bindings.get(cid, {}), metadata[cid]["fold_order"])
        updated[cid] = record
    if updated or removed or stored_tip != current_tip or stored_epoch != epoch \
            or (index.meta("source_checkpoint") is None and _checkpoint_many([_checkpoint_scope(ROOM_CHAT, current_tip)]) is not None):
        if incremental:
            source_digest, source_checkpoints, source_count = _indexed_advance(
                delta, source_digest, source_count, source_checkpoints)
        else:
            source_digest, source_checkpoints, source_count = (_indexed_digest(room_events),
                                                               _indexed_checkpoints(room_events), len(room_events))
        index.save(updated, current_tip, epoch, remove=removed, source_digest=source_digest,
                   source_checkpoints=source_checkpoints, source_count=source_count, source_events=delta)
    if index.publish is not None:
        return {}  # The verifier only advances the index.
    return _indexed_document(handle, index.records_for(handle), room_events, observe, page)


def _indexed_ledger(handle: str, observe: bool = True, page: dict | None = None,
                    revision_inputs: dict | None = None, required: bool = False, generation: str | None = None, publish=None,
                    rebuild: bool = False) -> dict:
    index = None
    try:
        try:
            index = _VerifiedIndex(read_only=required)
            index.publish = publish
            return _indexed_ledger_from(handle, observe, index, page, revision_inputs, required, generation, rebuild)
        except (sqlite3.DatabaseError, json.JSONDecodeError) as exc:
            if _sqlite_busy(exc):
                raise SystemExit(75)
            if required:
                raise SystemExit(75)
            if index is None:
                index = _VerifiedIndex()
            index.reset()
            index.publish = publish
            return _indexed_ledger_from(handle, observe, index, page, revision_inputs)
    finally:
        if index is not None:
            index.close()


_LATEST_SOURCE = object()


def _verified_source_events(room: str, checkpoints: list[dict], cut=_LATEST_SOURCE) -> tuple[list[dict], str | None]:
    filters = {"room": room, "stream": STREAM, "limit": PAGE}

    def finish(events: list[dict], tip=_LATEST_SOURCE) -> tuple[list[dict], str | None]:
        if tip is _LATEST_SOURCE:
            tip = events[-1]["id"] if events else None
        if cut is not _LATEST_SOURCE:
            tip = cut
        if tip is not None:
            ids = [event["id"] for event in events]
            if tip in ids:
                events = events[:ids.index(tip) + 1]
            else:
                tip = events[-1]["id"] if events else None
        if _EVENTS_SNAPSHOT is not None:
            _EVENTS_SNAPSHOT[tuple(sorted(filters.items()))] = list(events)
            _EVENTS_SNAPSHOT[(("room", room),)] = list(events)
        return events, tip

    if cut is None:
        return finish([])
    if not checkpoints:
        return finish(_paged_events(filters))
    tip = _room_tip(room) if cut is _LATEST_SOURCE else cut
    try:
        if not all(isinstance(checkpoint, dict) and isinstance(checkpoint.get("id"), str)
                   and isinstance(checkpoint.get("digest"), str) for checkpoint in checkpoints):
            raise ValueError("invalid source checkpoints")

        def page(checkpoint: dict | None) -> list[dict]:
            query = dict(filters)
            if checkpoint is not None:
                query["since_event_id"] = checkpoint["id"]
            rows = _rpc("mempalace_event_list", {**query, "order": "asc"}).get("events") or []
            sequences = [row.get("seq") for row in rows]
            if any(not isinstance(seq, int) for seq in sequences) or sequences != sorted(set(sequences)):
                raise LogstreamError(_UNORDERED)
            return rows

        starts = [None] + checkpoints[:-1]
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(starts))) as executor:
            pages = list(executor.map(page, starts))
        events = []
        digest = None
        for checkpoint, rows in zip(checkpoints, pages):
            ids = [row.get("id") for row in rows]
            if checkpoint["id"] not in ids:
                raise ValueError("source checkpoint is missing")
            rows = rows[:ids.index(checkpoint["id"]) + 1]
            if len(rows) != PAGE or _indexed_digest(rows, digest) != checkpoint["digest"]:
                raise ValueError("source checkpoint changed")
            events.extend(rows)
            digest = checkpoint["digest"]
        tail = _paged_events(dict(filters), since=checkpoints[-1]["id"])
        events.extend(tail)
        if tip not in [event["id"] for event in events]:
            raise ValueError("source cut is missing")
        return finish(events, tip)
    except (ValueError, LogstreamError) as exc:
        if isinstance(exc, LogstreamError) and str(exc) != _UNORDERED and not _cursor_refused(exc) \
                and not (exc.code == -32602 and "Unknown parameter 'order'" in str(exc)):
            raise
        return finish(_paged_events(filters))


@_verify_timed("projection_status")
def _verified_projection_status(snapshot: bool = False, fresh_proofs: bool = False, presence_doc: dict | None = None) -> dict:
    if not _state_path("verified-index.sqlite3").exists():
        return {"ready": False, "source_tip": None, "projection_tip": None,
                "epoch": _indexed_epoch(), "verifier_version": _INDEX_VERSION,
                "projection_ready": False, "presence_ready": False}
    projection_tip = None
    stored_epoch = stored_digest = stored_version = stored_proof = None
    projection_mutations = 0
    source_checkpoints = []
    if _state_path("verified-index.sqlite3").exists():
        index = None
        try:
            index = _VerifiedIndex(read_only=True)
            projection_tip = index.meta("tip")
            projection_mutations = index.projection_mutations()
            stored_epoch = index.meta("epoch")
            stored_digest = index.meta("source_digest")
            stored_version = index.meta("version")
            stored_proof = index.meta("source_checkpoint")
            source_checkpoints = index.meta("source_checkpoints", [])
            if (projection_tip is not None and not isinstance(projection_tip, str)) \
                    or (stored_epoch is not None and not isinstance(stored_epoch, dict)) \
                    or (stored_digest is not None and not isinstance(stored_digest, str)) \
                    or (stored_version is not None and not isinstance(stored_version, int)) \
                    or (stored_proof is not None and not isinstance(stored_proof, dict)) \
                    or not isinstance(source_checkpoints, list):
                raise ValueError("invalid verified index metadata")
        except (sqlite3.DatabaseError, json.JSONDecodeError, ValueError):
            projection_tip = None
            stored_epoch = stored_digest = stored_version = stored_proof = None
            source_checkpoints = []
        finally:
            if index is not None:
                index.close()
    presence_doc = _presence_state_read(_state_path("presence-state.json")) if presence_doc is None else presence_doc
    presence_cut = (presence_doc or {}).get("tip") or {}
    presence_proof = (presence_doc or {}).get("source_checkpoint")
    proof_ready = presence_proof_ready = False
    current = presence_events = []
    current_tip = projection_tip
    presence_tip = presence_cut.get("id")
    proof_available = False
    if stored_proof and presence_proof:
        if fresh_proofs:
            proof_available = proof_ready = presence_proof_ready = True
            current_tip = stored_proof.get("through_event_id") if snapshot else _room_tip(ROOM_CHAT)
        else:
            scopes = ([_checkpoint_scope(ROOM_CHAT, projection_tip), _checkpoint_scope(ROOM_PRESENCE, presence_tip)]
                      if snapshot else [{"stream": STREAM, "room": ROOM_CHAT}, {"stream": STREAM, "room": ROOM_PRESENCE}])
            proofs = _checkpoint_many(scopes)
            if not snapshot and proofs:
                empty = [index for index, checkpoint in enumerate(proofs)
                         if checkpoint.get("ready") and checkpoint.get("through_event_id") is None]
                if empty:
                    replacements = _checkpoint_many([_checkpoint_scope(scopes[index]["room"], None) for index in empty])
                    if replacements is not None:
                        for index, replacement in zip(empty, replacements):
                            proofs[index] = replacement
            proof_available = proofs is not None
            if proof_available:
                matches = [checkpoint.get("ready") and checkpoint.get("checkpoint_version") == 1
                           and checkpoint.get("source_replica") == stored.get("source_replica")
                           and checkpoint.get("source_epoch") == stored.get("source_epoch")
                           and checkpoint.get("through_event_id") == stored.get("through_event_id")
                           and checkpoint.get("digest") == stored.get("digest")
                           for checkpoint, stored in zip(proofs, [stored_proof, presence_proof])]
                proof_ready, presence_proof_ready = matches
                if not snapshot:
                    current_tip = proofs[0].get("through_event_id")
    if not proof_ready and not proof_available:
        current, current_tip = _verified_source_events(
            ROOM_CHAT, source_checkpoints, projection_tip if snapshot else _LATEST_SOURCE)
        presence_events, presence_tip = _verified_source_events(
            ROOM_PRESENCE, (presence_doc or {}).get("source_checkpoints") or [],
            presence_cut.get("id") if snapshot else _LATEST_SOURCE)
    local_epoch = _verification_epoch()
    epoch = ({**local_epoch, "presence_tip": (stored_epoch or {}).get("presence_tip"),
              "keys_tip": (stored_epoch or {}).get("keys_tip")} if snapshot else _indexed_epoch())
    epoch_matches = (all((stored_epoch or {}).get(key) == value for key, value in local_epoch.items())
                     if snapshot else stored_epoch == epoch)
    ready = (stored_version == _INDEX_VERSION and projection_tip == current_tip and epoch_matches and not projection_mutations
             and (proof_ready or (not proof_available and stored_digest == _indexed_digest(current))))
    presence_ready = bool(presence_doc and (presence_proof_ready or (not proof_available and presence_doc.get("source_digest") == _indexed_digest(presence_events)))
                          and (presence_doc.get("tip") or {}).get("id") == presence_tip
                          and (not snapshot or presence_tip == (stored_epoch or {}).get("presence_tip")))
    result = {"ready": bool(ready and presence_ready), "source_tip": current_tip,
              "projection_tip": projection_tip, "epoch": epoch,
              "verifier_version": _INDEX_VERSION, "projection_ready": bool(ready),
              "presence_ready": presence_ready}
    if snapshot and result["ready"]:
        result["verified_generation"] = _generation_commitment(
            projection_tip, stored_epoch, stored_digest, presence_tip, presence_doc["source_digest"])
        result["revision_inputs"] = {"chat_tip": projection_tip, "presence_tip": epoch["presence_tip"],
                                     "keys_tip": epoch["keys_tip"],
                                     "verification_epoch": {key: value for key, value in local_epoch.items()}}
        _PRESENCE_STATE_MEMO.update(derived=_derive_presence(presence_doc["maps"]), at=time.perf_counter())
    return result


@contextlib.contextmanager
def _verified_writer():
    path = _state_path("verified-index.lock")
    try:
        with open(path, "a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SystemExit(75)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
    except OSError:
        raise SystemExit(75)


@contextlib.contextmanager
def _projection_guard(writer: bool = False):
    # Only the final SQLite commit and presence rename need exclusion.
    # Generation checks still cover ordinary writers, resets and failures.
    path = _state_path("verified-publish.lock")
    try:
        lock = path.open("a" if writer else "r")
    except FileNotFoundError:
        if writer:
            raise
        yield  # A cold or older projection has no cooperating writer yet.
        return
    with lock:
        fcntl.flock(lock, fcntl.LOCK_EX if writer else fcntl.LOCK_SH)
        yield


def _presence_bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


@_verify_timed("advance")
def _advance_verified_projection() -> dict:
    snapshot_events()
    try:
        live = _state_path("presence-state.json")
        previous = _presence_bytes(live)
        status = _verified_projection_status(snapshot=True)
        release_events()
        snapshot_events()
        if not status["projection_ready"]:
            filters = {"room": ROOM_CHAT, "stream": STREAM, "limit": PAGE}
            events, _ = _verified_source_events(ROOM_CHAT, [])
            _EventsCache(filters).replace(events, tip={"id": events[-1]["id"], "seq": events[-1].get("seq")} if events else None)
        # Keep the previous cut readable while folding chat history. An
        # append after refresh belongs to the next pass, even if it arrives
        # before the index writer samples the other rooms.
        with tempfile.TemporaryDirectory(dir=live.parent) as directory:
            staged = Path(directory) / live.name
            if previous is not None and status["presence_ready"] and _presence_bytes(live) == previous:
                staged.write_bytes(previous)
                staged.chmod(0o600)
            local_epoch = _verification_epoch()
            _presence_state_refresh(staged)
            doc = _presence_state_read(staged)
            if doc is None:
                raise LogstreamError("cannot stage verified presence")
            inputs = {"presence_tip": doc["tip"].get("id"), "keys_tip": _room_tip(ROOM_KEYS),
                      "verification_epoch": local_epoch}
            changed = staged.read_bytes() != previous

            def publish(db=None):
                # Do not rewind a concurrent ordinary refresh. A split
                # generation stays unready until the next pass.
                with open(live.with_suffix(".lock"), "a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    replace = changed and _presence_bytes(live) == previous
                    with _projection_guard(writer=True):
                        if db is not None:
                            db.commit()
                        if replace:
                            staged.replace(live)

            _HOSTS_CACHE.update(at=0.0)
            _indexed_ledger(me(), observe=False, revision_inputs=inputs, publish=publish,
                            rebuild=not status["projection_ready"])
            if changed and staged.exists():
                publish()  # Unchanged chat metadata, e.g. proof backfill.
            final_doc = doc if staged.exists() and _presence_bytes(live) == staged.read_bytes() else None
        return _verified_projection_status(fresh_proofs=True, presence_doc=final_doc)
    finally:
        release_events()


def cmd_verify(args) -> None:
    if sum(bool(value) for value in (args.status, args.once, args.follow)) != 1:
        raise SystemExit("a2a: choose exactly one of --status, --once or --follow")
    if args.status:
        print(json.dumps(_verified_projection_status()))
        return
    cursor = relay_tip()
    epoch = {}
    rebuild = False
    with _verified_writer():
        try:
            status = _advance_verified_projection()
        except LogstreamError as exc:
            if not args.follow:
                raise
            if _cursor_refused(exc):
                cursor = None
            status = None
            rebuild = True
        if status is not None:
            print(json.dumps(status), flush=args.follow)
            epoch = status["epoch"]
            rebuild = not status["ready"]
        if args.follow:
            idle = 0
            presence_due = None
            retry_immediately = False
            while True:
                periodic = False
                wait_ms = 5000 if presence_due is None else max(1, min(5000, int((presence_due - time.monotonic()) * 1000)))
                try:
                    if rebuild and not retry_immediately:
                        if presence_due is None:
                            presence_due = time.monotonic() + 1.0
                        wait_ms = max(1, int((presence_due - time.monotonic()) * 1000))
                        filters = {"since_event_id": cursor, "limit": PAGE} if cursor else {"limit": PAGE}
                        arrived = wait_events(wait_ms, **filters)
                        if arrived:
                            cursor = arrived[-1]["id"]
                            if {event.get("room") for event in arrived} == {ROOM_PRESENCE} and time.monotonic() < presence_due:
                                continue
                            retry_immediately = any(event.get("room") == ROOM_CHAT for event in arrived)
                        elif time.monotonic() < presence_due:
                            continue
                        rebuild = False
                        idle = 0
                    elif rebuild:
                        rebuild = False
                        retry_immediately = False
                        idle = 0
                    else:
                        filters = {"since_event_id": cursor, "limit": PAGE} if cursor else {"limit": PAGE}
                        arrived = wait_events(wait_ms, **filters)
                        if arrived:
                            cursor = arrived[-1]["id"]
                            rooms = {event.get("room") for event in arrived}
                            if rooms == {ROOM_PRESENCE}:
                                now = time.monotonic()
                                if presence_due is None:
                                    presence_due = now + 1.0
                                if now < presence_due:
                                    continue
                            else:
                                presence_due = None
                                idle = 0
                                retry_immediately = any(event.get("room") == ROOM_CHAT for event in arrived)
                        elif presence_due is not None and time.monotonic() < presence_due:
                            continue
                        else:
                            tip = relay_tip()
                            current_epoch = _verification_epoch()
                            if presence_due is not None and time.monotonic() >= presence_due:
                                pass
                            elif tip == cursor and all(epoch.get(key) == value for key, value in current_epoch.items()):
                                idle += 1
                                if idle < 3:
                                    continue
                                periodic = True
                            else:
                                idle = 0
                                cursor, epoch = tip, current_epoch
                except LogstreamError as exc:
                    if _cursor_refused(exc):
                        cursor = None
                        rebuild = True
                    presence_due = None
                    retry_immediately = False
                    time.sleep(1)
                    continue
                try:
                    status = _advance_verified_projection()
                except LogstreamError as exc:
                    if _cursor_refused(exc):
                        cursor = None
                    rebuild = True
                    presence_due = None
                    retry_immediately = False
                    continue
                if not periodic:
                    print(json.dumps(status), flush=True)
                epoch = status["epoch"]
                rebuild = not status["ready"]
                idle = 0
                presence_due = None
                if status["ready"]:
                    retry_immediately = False


def _require_verified_projection() -> tuple[dict, str]:
    status = _verified_projection_status(snapshot=True)
    if not status["ready"]:
        raise SystemExit(75)
    return status["revision_inputs"], status["verified_generation"]


def presence_harnesses(handles: set[str] | None = None) -> dict[str, str]:
    """Every handle vouched presence has named, with the harness it last ran on."""
    derived = _presence_scoped(handles) if handles is not None and _PRESENCE_STATE_MEMO["derived"] is None and not _state_path("presence-state.json").exists() else _presence_state_refresh()
    return dict(derived["harness"])


def harness_of_handle(handle: str, known: dict[str, str] | None = None) -> str:
    """The harness an agent runs on, as its presence says.

    Presence events carry both the handle and the harness, so a chosen
    name resolves the same way a default one does. Without any presence
    for the handle, the default handle shape, harness then tag, is read;
    a handle that fits neither is `unknown`, never a guess."""
    if known is None:
        known = presence_harnesses()
    if handle in known:
        return known[handle]
    prefix = handle.rsplit("-", 1)[0] if "-" in handle else handle
    return prefix if prefix in set(HARNESS_COMMS.values()) else "unknown"


def session_handles() -> dict[str, str]:
    """deck_session -> the handle its agent last announced, from presence.

    The resolution handle_for_session applies, folded once for every
    session presence names: the newest presence event for a session names
    its agent, chosen name or default, whether or not the agent is still
    reachable."""
    derived = _presence_state_refresh()
    return dict(derived["session_handle"])


def _session_handle(derived: dict, deck_session: str, harness: str, mixed_harness: bool, mixed_sessions: set[str] | None = None) -> str:
    if not mixed_harness:
        return derived["session_handle"].get(deck_session) or f"{harness}-{handle_tag(deck_session, 0)}"
    by_harness = derived["session_harness_handle"]
    named = by_harness.get((deck_session, harness))
    if named is not None:
        return named
    known = {session for session, _ in by_harness} if mixed_sessions is None else mixed_sessions
    if deck_session in known:
        return f"{harness}-{handle_tag(deck_session, 0)}"
    return derived["session_handle"].get(deck_session) or f"{harness}-{handle_tag(deck_session, 0)}"


def handle_for_session(deck_session: str, harness: str, mixed_harness: bool = False) -> str:
    """The effective handle of the agent running under a Deck session.

    An agent may have chosen a name with `a2a name`; its presence events
    carry the chosen handle and session id. The newest presence for that
    session names the agent, whether or not it is still reachable. With
    `mixed_harness`, resolution narrows to the requested harness; without
    a matching presence there, the default uses that harness and the
    session id's first four characters."""
    return _session_handle(_presence_state_refresh(), deck_session, harness, mixed_harness)


def session_harness_handles() -> dict[str, dict[str, str]]:
    derived = _presence_state_refresh()
    mixed_sessions = {session for session, _ in derived["session_harness_handle"]}
    sessions = set(derived["session_handle"]) | mixed_sessions
    harnesses = sorted(set(HARNESS_COMMS.values()))
    return {session: {harness: _session_handle(derived, session, harness, True, mixed_sessions) for harness in harnesses}
            for session in sorted(sessions)}


def cmd_ledger(args) -> None:
    options = vars(args)
    required = options.get("require_verified", False)
    if required and os.environ.get("A2A_VERIFIED_INDEX") != "1":
        raise SystemExit("a2a: --require-verified needs A2A_VERIFIED_INDEX=1")
    args.recent = options.get("recent")
    args.chat = options.get("chat")
    args.before = options.get("before")
    args.through = options.get("through") or []
    args.revision_only = options.get("revision_only", False)
    paged = args.recent is not None or args.chat is not None or args.before is not None or bool(args.through)
    if args.revision_only and (paged or args.index):
        raise SystemExit("--revision-only cannot be combined with --recent, --chat, --before, --through or --index")
    if (args.chat is None) != (args.before is None):
        raise SystemExit("--chat and --before must be used together")
    if args.through and (args.chat is not None or args.before is not None):
        raise SystemExit("--through cannot be combined with --chat or --before")
    if any(not isinstance(anchor, str) or not anchor for anchor in args.through):
        raise SystemExit("--through requires a nonempty event ID")
    if args.index and (paged or args.revision_only):
        raise SystemExit("--index cannot be combined with --recent, --chat, --before, --through or --revision-only")
    if args.probe:
        if paged or args.revision_only:
            raise SystemExit("--probe cannot be combined with paging or --revision-only")
        _rpc("mempalace_event_list", {"stream": STREAM, "room": ROOM_PRESENCE, "limit": 1})
        return
    revision_inputs = verified_generation = None
    page = {"recent": args.recent if args.recent is not None else 30, "chat_id": args.chat, "before": args.before, "through": args.through} if paged else None

    guard = contextlib.ExitStack()

    def emit(document: dict) -> None:
        guard.close()
        if verified_generation is not None:
            document = {**document, "verified_generation": verified_generation}
        print(json.dumps(document, indent=None if args.compact else 2))

    def revision_for(handle: str) -> str:
        try:
            revision = _agent_revision(handle, revision_inputs)
            if required:
                _check_required_generation(revision_inputs["chat_tip"], _indexed_epoch(revision_inputs), verified_generation)
            return revision
        except (sqlite3.DatabaseError, json.JSONDecodeError):
            raise SystemExit(75)

    snapshot_events()
    try:
        if required:
            guard.enter_context(_projection_guard())
            revision_inputs, verified_generation = _require_verified_projection()
        elif paged or args.revision_only:
            revision_inputs = _revision_inputs()
        if args.session:
            if not args.harness:
                raise SystemExit("--for-session needs --harness")
            handle = handle_for_session(args.session, args.harness, getattr(args, "by_harness", False))
            if args.revision_only:
                # codeql[py/clear-text-logging-sensitive-data]
                emit({"agent": handle, "agent_revision": revision_for(handle)})
            elif paged:
                revision = _agent_revision(handle, revision_inputs)
                # codeql[py/clear-text-logging-sensitive-data]
                emit(_paged_ledger(ledger(handle, revision_inputs, page, required, verified_generation), revision, args.recent if args.recent is not None else 30, args.chat, args.before, args.through))
            else:
                # codeql[py/clear-text-logging-sensitive-data]
                emit(ledger(handle, revision_inputs, required=required, generation=verified_generation))
            return
        handle = args.handle or me()
        if args.revision_only:
            # codeql[py/clear-text-logging-sensitive-data]
            emit({"agent": handle, "agent_revision": revision_for(handle)})
        elif args.index:
            # codeql[py/clear-text-logging-sensitive-data]
            emit(ledger_index(getattr(args, "by_harness", False), revision_inputs, required, verified_generation))
        elif paged:
            revision = _agent_revision(handle, revision_inputs)
            # codeql[py/clear-text-logging-sensitive-data]
            emit(_paged_ledger(ledger(handle, revision_inputs, page, required, verified_generation), revision, args.recent if args.recent is not None else 30, args.chat, args.before, args.through))
        else:
            # codeql[py/clear-text-logging-sensitive-data]
            emit(ledger(handle, revision_inputs, required=required, generation=verified_generation))
    finally:
        guard.close()
        release_events()


# ── Commands ────────────────────────────────────────────────────────────────


def cmd_whoami(args) -> None:
    print(me())


def cmd_name(args) -> None:
    courier_ensure()
    set_handle(args.handle)
    announce("online")
    print(f"you are now {args.handle}")


def cmd_up(args) -> None:
    courier_ensure()
    announce("online")
    print(f"{me()} online")


def cmd_down(args) -> None:
    announce("offline")
    print(f"{me()} offline")


def cmd_key(args) -> None:
    if args.key_command == "init":
        print(key_init())
        return
    if args.key_command == "show":
        key = require_host_key()
        print(key.fingerprint)
        if args.public:
            print(base64.b64encode(key.public).decode())
        return
    if args.key_command == "announce":
        event = announce_key()
        print(f"announced {metadata_of(event)['fingerprint']} for {socket.gethostname()}")
        return
    if args.key_command == "trust":
        fp = args.fingerprint.strip().lower()
        if len(fp.replace("-", "")) != 24:
            raise SystemExit("a2a: a fingerprint is 24 characters in groups of four, as `a2a key show` prints it")
        pin_host(args.host, fp)
        st = host_key_status(args.host)
        print(f"pinned {args.host} {fp} ({st['status']})")
        return
    if args.key_command == "migrate":
        try:
            done = key_migrate()
        except LogstreamError as exc:
            raise SystemExit(f"a2a: the relay did not answer, so the migration is incomplete; run `a2a key migrate` again once it is up ({exc})")
        if done["migrated"]:
            print(f"replaced the pre-sealing key with a sealing key, fingerprint {done['fingerprint']}; read it to your peers, who re-pin with `a2a key trust {socket.gethostname()} {done['fingerprint']}`")
        if done["announced"]:
            print(f"announced {done['fingerprint']} for {socket.gethostname()}")
        print(f"recorded {done['recorded']} pre-sealing chat event(s) as this host's readable history")
        return
    if args.key_command == "history":
        if not args.none and not args.source:
            raise SystemExit("choose `a2a key history --none` or `a2a key history --from FILE`")
        count = key_history(Path(args.source) if args.source else None)
        print(f"recorded {count} pre-sealing chat event(s) as this host's readable history")
        return
    if args.key_command == "status":
        announced, trust = announced_keys(), read_trust()
        hosts = sorted(set(announced) | set(trust) | {socket.gethostname()})
        for host in hosts:
            st = host_key_status(host, announced, trust)
            if st["status"] == "self":
                mine = load_host_key()
                fp = mine.fingerprint if mine else ("(pre-sealing key; run `a2a key migrate`)" if host_key_format() == "x25519" else "(no key; run `a2a key init`)")
                print(human_fields([("Host", json.dumps(host, ensure_ascii=False)), ("Trust", "self"), ("Fingerprint", fp)]) + "\n")
                continue
            print(human_fields([("Host", json.dumps(host, ensure_ascii=False)), ("Trust", st["status"]), ("Announced", st.get("fingerprint") or "—"), ("Pinned", st.get("pinned") or trust.get(host) or "—")]) + "\n")
        return
    raise SystemExit("choose a host-key action; use `a2a key --help`")


def cmd_who(args) -> None:
    courier_ensure()
    scope = resolve_project_scope(args.project)
    rows = scoped_roster(roster(), scope)
    if args.json:
        print(json.dumps(rows, indent=2))
        return
    if not rows:
        print(human_prose("No agents online in the selected project. For another known project, use `a2a who --project NAME`."))
        return
    announced, trust = announced_keys(), read_trust()
    print("Reachable agents\n")
    for handle, meta in sorted(rows.items(), key=lambda kv: kv[1]["age_s"]):
        key = host_key_status(meta.get("host") or "", announced, trust)["status"]
        print(human_text(handle, layout=False) + (" (you)" if handle == me() else ""))
        name = meta.get("display_name")
        fields = [("Name", json.dumps(name, ensure_ascii=False) if isinstance(name, str) and name else "—"),
                  ("Harness", json.dumps(meta.get("harness", "?"), ensure_ascii=False)),
                  ("Host", json.dumps(meta.get("host", "?"), ensure_ascii=False)),
                  ("Project", json.dumps(meta.get("project", "?"), ensure_ascii=False)), ("State", meta["state"]),
                  ("Source", meta.get("via") or "—"), ("Trust", key), ("Seen", f"{meta['age_s']}s ago")]
        if meta.get("harness") == "codex":
            fields.append(("Queue", "ready" if meta.get("native_session") else "pending"))
        # Pair short fields only when both fit; never truncate routing identifiers.
        while fields:
            label, value = fields.pop(0)
            line = f"  {label}: {human_text(value, layout=False)}"
            if fields:
                next_label, next_value = fields[0]
                pair = line + f"  |  {next_label}: {human_text(next_value, layout=False)}"
                if len(pair) <= terminal_width():
                    fields.pop(0)
                    line = pair
            print(textwrap.fill(line, terminal_width(), subsequent_indent="    > ",
                                break_long_words=False, break_on_hyphens=False))
        print()


@contextlib.contextmanager
def _verified_read():
    """Share verification within one command, starting from live relay events.

    Acknowledgements still read live. Never carry membership over an append.
    """
    global _VERIFIED_CHATS_SNAPSHOT
    previous = _VERIFIED_CHATS_SNAPSHOT
    _VERIFIED_CHATS_SNAPSHOT = {}
    try:
        yield
    finally:
        _VERIFIED_CHATS_SNAPSHOT = previous


def _live_chat_state(chat_id: str) -> dict | None:
    # Each send checks this chat twice, before and after the append.
    # Keep both reads independent of the size of unrelated histories, and
    # of anything the command folded in this chat before the append.
    if _VERIFIED_CHATS_SNAPSHOT is not None:
        _VERIFIED_CHATS_SNAPSHOT.pop(chat_id, None)
    events = [e for e in chat_events(chat_id) if e.get("correlation_id") == chat_id]
    return chat_state(events) if events else None


def _send(chat_id: str, text: str, type_: str = "chat.message", status: str = "open", to: str | None = None, selected_member: str | None = None, **meta) -> dict:
    """Address a pair to the peer's handle and a room to its chat id."""
    meta.setdefault("host", socket.gethostname())
    meta["lifecycle"] = "hosted"
    # The chat's current membership is what decides who reads this event,
    # so it is read for every type, not only for messages.
    st = _live_chat_state(chat_id)
    if selected_member and (not st or selected_member not in st["members"] or selected_member in st["left"]):
        raise SystemExit(f"[{chat_id}] {selected_member} is no longer participating; name a chat or active member")
    if type_ == "chat.message":
        require_recipient(chat_id, st)
        require_live_member(chat_id, st, "reply to")
    # Every event that leaves this host carries text or names a member; the
    # hosts that will read it must all be pinned before anything is appended.
    if type_ == "chat.invite":
        recipients = list(meta.get("members") or [])
    elif st:
        recipients = other_members(st)
    else:
        recipients = [to] if to and to != chat_id else []
    if type_ == "chat.join" and meta.get("member"):
        recipients = recipients + [meta["member"]]
    require_history_recorded()
    binding = chat_binding(chat_id) if st else None
    hosts = require_pinned_hosts([r for r in recipients if r and r != me()], binding=binding)
    refuse_credential_shapes(text)
    # A chat's bodies are sealed between its two hosts for its whole life:
    # a message while the other host has nobody active still seals to it,
    # so a member who joins there later reads the shared history whole,
    # and a lone opener's close reads there too.
    for other in (binding[0] or set()) if binding else set():
        if other != socket.gethostname() and other not in hosts:
            hosts[other] = require_host_pinned(other, f"the other host of chat {chat_id}")
    eid = None
    if type_ == "chat.invite":
        # The chat's id is the opener's: derived from this host's key and
        # the invitation's box id, so nobody else can claim it. A pair is
        # addressed to the peer, a room to the chat.
        eid = secrets.token_hex(16)
        chat_id = chat_id_for(require_host_key().fingerprint, eid)
        if to is None:
            to = chat_id
    elif to is None:
        others = other_members(st)
        to = others[0] if len(others) == 1 else chat_id
    body, meta["enc"] = seal_body(text, type_, chat_id, to, hosts, meta, after=chat_frontier(chat_id) if st else [], eid=eid)
    event = append(type_, ROOM_CHAT, to=to, correlation_id=chat_id, body=body, status=status, metadata=meta)
    if type_ == "chat.message":
        # The membership snapshot above is not a transaction. Verify the
        # committed event's route, not the chat's possibly newer membership.
        try:
            committed = _live_chat_state(chat_id)
        except LogstreamError:
            raise SystemExit(f"[{chat_id}] message appended, but its acceptance could not be confirmed; inspect `a2a read {chat_id}` before retrying")
        if not committed or event["id"] not in committed["routes"]:
            raise SystemExit(f"[{chat_id}] message appended, but its acceptance could not be confirmed; inspect `a2a read {chat_id}` before retrying")
        if not committed["routes"][event["id"]]:
            raise SystemExit(f"[{chat_id}] message was not accepted for any recipient; nothing sent")
    return event


def cmd_chat(args) -> None:
    courier_ensure()
    with _verified_read():
        peers = [p for p in args.peers.split(",") if p]
        if not peers or me() in peers:
            raise SystemExit("name the peer(s), comma-separated: `a2a chat bob,carol \"...\"`")
        text = " ".join(args.text).strip() or (sys.stdin.read().strip() if not sys.stdin.isatty() else "")
        if not text:
            raise SystemExit('message text is required; use `a2a chat PEER "Hello"` or pipe text on stdin')
        scope = resolve_project_scope(args.project)
        known = roster()
        offline = [p for p in peers if p not in known]
        if offline and not args.force:
            raise SystemExit(f"{', '.join(offline)} not online (`a2a who`); use --force to leave a message anyway")
        require_pinned_hosts(peers, known)
        require_project_recipients(scope, peers, known, force=args.force)
        cid = open_chat_with(*peers)
        if cid:
            acknowledge_chat(cid)
            _send(cid, text)
            print(f"[{cid}] sent to {', '.join(peers)}")
        else:
            event = _send(new_chat_id(), text, type_="chat.invite", to=(peers[0] if len(peers) == 1 else None), members=[me()] + peers)
            cid = event["correlation_id"]
            print(f"[{cid}] chat opened with {', '.join(peers)}")
            found = harness_process()
            if found and found[1] == "kimi":
                print(KIMI_RECEIVE)
        for peer in peers:
            info = known.get(peer, {})
            if info.get("harness") == "codex":
                project = human_text(scope["project_name"], layout=False)
                source = human_text(info.get("via") or "unknown", layout=False)
                queue = "ready" if info.get("native_session") else "pending"
                print(f"note: {peer} is in {project} via {source}, seen {info.get('age_s', '?')}s ago; Codex queue {queue}")
        for note in wake_limits(peers, known):
            print(note)
    # The wait reads live, outside the shared read: what it waits for is
    # exactly what has arrived since the fold above.
    if args.wait:
        _wait(cid, args.wait)
    else:
        print("(native receive hooks may notify you; use a2a wait or a2a inbox to receive replies)")


def cmd_reply(args) -> None:
    courier_ensure()
    with _verified_read():
        text = list(args.text)
        cid = resolve_chat(args.chat, text)
        body = " ".join(text).strip() or (sys.stdin.read().strip() if not sys.stdin.isatty() else "")
        if not body:
            raise SystemExit('message text is required; use `a2a reply CHAT_ID "Hello"` or pipe text on stdin')
        st = my_chats()[cid]
        require_live_member(cid, st, "reply to")
        require_recipient(cid, st)
        acknowledge_chat(cid)
        _send(cid, body, selected_member=args.chat if args.chat in st["members"] else None)

    print(f"[{cid}] sent to {peer_of(st)}")
    for note in wake_limits(other_members(st), roster()):
        print(note)
    if args.wait:
        _wait(cid, args.wait)


@_verified_read()
def cmd_accept(args) -> None:
    cid = resolve_chat(args.chat, args.text)
    require_live_member(cid, my_chats()[cid], "accept")
    acknowledge_chat(cid)
    _send(cid, " ".join(args.text), type_="chat.accept", status="claimed")
    print(f"[{cid}] accepted")


@_verified_read()
def cmd_decline(args) -> None:
    _leave(args, decline=True)


@_verified_read()
def cmd_add(args) -> None:
    handles = list(args.handle)
    cid = resolve_chat(args.chat, handles)
    if not handles:
        raise SystemExit("member handles are required; use `a2a add CHAT_ID HANDLE [HANDLE ...]`")
    st = my_chats()[cid]
    require_live_member(cid, st, "add to")
    pending = []
    for handle in handles:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", handle):
            raise SystemExit(f"'{handle[:24]}' is not a handle: letters, digits, '.', '_', '-' only, max 64")
        if handle == cid:
            raise SystemExit(f"[{cid}] cannot add the chat id as a member handle")
        if handle in st["members"] and handle not in st["left"]:
            print(f"[{cid}] {handle} is already in the chat")
            continue
        if handle in st["left"]:
            raise SystemExit(f"[{cid}] {handle} left this chat; start a new chat to invite them again")
        # Every body so far was sealed to the hosts the chat's keys fixed
        # at its first sealed event; a member on a host outside that set
        # could read none of it, and no host can re-seal history for them.
        # The set stays fixed whoever has left since, and presence, which
        # anyone writes, does not place the newcomer: their own host's
        # key does.
        chat_hosts, handle_hosts = chat_binding(cid)
        newcomer = handle_hosts.get(handle) or authenticated_hosts().get(handle)
        if chat_hosts is not None:
            if not newcomer:
                raise SystemExit(f"[{cid}] {handle} has no host any key vouches for (never seen online from a pinned host), so they cannot be placed in this chat; nothing was sent")
            if newcomer not in chat_hosts:
                raise SystemExit(f"[{cid}] {handle} is on {newcomer}, and this chat's hosts are {', '.join(sorted(chat_hosts))}; a chat's hosts are fixed when it opens, so start a new chat that includes them from the first message")
        if handle not in pending:
            pending.append(handle)
    if pending:
        scope = resolve_project_scope(args.project)
        require_project_recipients(scope, pending, roster(), force=True)
    for handle in pending:
        _send(cid, "", type_="chat.join", status="claimed", to=cid, member=handle)
        print(f"[{cid}] added {handle}")


@_verified_read()
def cmd_leave(args) -> None:
    _leave(args)


def _leave(args, decline: bool = False) -> None:
    cid = resolve_chat(args.chat, args.text)
    st = my_chats()[cid]
    if me() in st["left"]:
        print(f"[{cid}] you already left")
        return
    require_live_member(cid, st, "leave")
    if me() == st["opened_by"]:
        raise SystemExit(f"[{cid}] you opened this chat; use `a2a end {cid}` to end it for everyone")
    acknowledge_chat(cid)
    try:
        _send(cid, " ".join(args.text), type_="chat.decline" if decline else "chat.leave", status="failed" if decline else "superseded")
        # Confirmed against the room as it holds the departure now, not the
        # membership this command folded before appending it.
        after = _live_chat_state(cid) or {}
    except LogstreamError as exc:
        command = "decline" if decline else "leave"
        raise LogstreamError(f"could not confirm departure; retry `a2a {command} {cid}`") from exc
    if me() in after["left"]:
        print(f"[{cid}] {'declined' if decline else 'you left'}")
    else:
        print(f"[{cid}] already {after['state']}")


@_verified_read()
def cmd_end(args) -> None:
    cid = resolve_chat(args.chat, args.text)
    st = my_chats()[cid]
    why = " ".join(args.text)
    if st["state"] in ("closed", "declined"):
        print(f"[{cid}] already {st['state']}")
        return
    if st["opened_by"] != me():
        # Resolve once: the first word may have been a reason, not a chat id.
        args.chat = cid
        _leave(args)
        return
    # Legacy openers can have left a still-live chat; end does not rejoin them.
    acknowledge_chat(cid)
    try:
        _send(cid, why or "closed", type_="chat.closed", status="superseded", close="opener")
    except LogstreamError as exc:
        raise LogstreamError(f"could not confirm close; retry `a2a end {cid}`") from exc
    print(f"[{cid}] closed for everyone")


@_verified_read()
def cmd_mark_read(args) -> None:
    wanted = set(args.event_id)
    # An id names a box, not a relay row: a row that has since been
    # replaced as the box's representative still names the box, so the
    # read receipt lands on whichever row the fold keeps now.
    scopes = {scope_str(scope_of(e)) for e in list_events(room=ROOM_CHAT) if e["id"] in wanted}
    # A hand-off that preceded a departure still needs its read receipt.
    events = [e for e in unread(include_left=True) if e["id"] in wanted or scope_str(scope_of(e)) in scopes]
    failed = mark_read(events)
    print(f"{len(events) - len(failed)} marked read")
    _report_unacked(failed)


def cmd_inbox(args) -> None:
    courier_ensure()
    if args.follow:
        # One JSON line of unread mail per relevant relay wake, forever: the
        # streaming peek the extension rungs follow. Nothing is marked
        # read here — the native receipt is the acknowledgement.
        if not args.json:
            raise SystemExit("a2a: --follow prints JSON lines; pair it with --json")
        follow_stream(chat_id=args.chat)
        return
    snapshot_events()
    try:
        _inbox_once(args)
    finally:
        release_events()


def _inbox_once(args) -> None:
    for_delivery = args.peek and args.json  # the extensions' gap peek
    events = unread(chat_id=args.chat, for_delivery=for_delivery)
    # What could not be read is reported beside what could, never marked
    # read: it is bounded to my chats since the cursor and within the hold.
    failures = unreadable_events(args.chat, my_chats(), inbox_cursor(for_delivery=for_delivery))
    if args.json:
        # The JSON view is what extensions deliver from: verified events
        # only. What could not be read is for a person, in the text view.
        print(json.dumps([opened(e) for e in events], indent=2))
    else:
        if not events and not failures:
            print("no unread messages")
        for e in events:
            print(human_event(e))
        for u in failures:
            print(human_unreadable(u))
    if not args.peek:
        # Cursor advancement must see the receipts mark_read is about to
        # append, never the acknowledgement list used to select the mail.
        snapshot_events()
        _report_unacked(mark_read(events))


ACK_WAKE_BATCH_S = 0.1

# A quiet slice of the follower (its wait returned nothing) costs one row,
# not a fold: the fold returns after this many quiet slices, so what changes
# without a relay row (a pin added here) is still read within a minute.
IDLE_REFOLD_SLICES = 12


def _ack_only(events: list[dict]) -> bool:
    return bool(events) and all(e.get("type") == "event.ack" for e in events)


def _wait(chat_id: str | None, timeout_s: float) -> list[dict]:
    deadline = time.monotonic() + timeout_s
    backoff_s = max(0.0, float(os.environ.get("A2A_WAIT_BACKOFF_S") or 1))
    durable = inbox_cursor()
    scan = durable  # moves over traffic that is not mine; the durable cursor does not
    try:
        initial = unread(durable, chat_id)
    except LogstreamError as exc:
        if _cursor_refused(exc):
            scan = None
        initial = []
    if initial:
        for e in initial:
            print(human_event(e))
        _report_unacked(mark_read(initial))
        return initial
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print("nothing arrived (timeout)")
            return []
        # Any room can wake the wait: a key or a presence arriving is what
        # turns an event that could not be verified into one addressed to
        # me, so what is unread is judged afresh from the durable cursor
        # each time, never only from what arrived since the last look.
        filters = {"limit": PAGE}
        if scan:
            filters["since_event_id"] = scan
        try:
            arrived = wait_events(int(min(remaining, 300) * 1000), **filters)
            if arrived and any(e.get("room") in (ROOM_PRESENCE, ROOM_KEYS) for e in arrived):
                # A dependency arrived: what is placed and which keys are
                # known is read again, not taken from a cache.
                _HOSTS_CACHE.update(at=0.0)
                _PUBLIC_KEYS_CACHE.update(at=0.0)
            if _ack_only(arrived):
                events = []
                if len(arrived) < PAGE and deadline - time.monotonic() > ACK_WAKE_BATCH_S:
                    time.sleep(ACK_WAKE_BATCH_S)
            else:
                events = unread(durable, chat_id)
        except LogstreamError as exc:
            # The same policy the follower keeps: a refused cursor is a
            # reset palace — rescan from the whole stream; anything else is
            # downtime — pause within the deadline, keep the state, try
            # again. A blip costs a cycle, never the command.
            if _cursor_refused(exc):
                scan = None
                continue
            time.sleep(min(backoff_s, max(0.0, deadline - time.monotonic())))
            continue
        # The scan commits only once the read it woke succeeded: a failed
        # listing retries from the same cursor rather than waiting out the
        # mail it has not processed yet.
        if arrived:
            scan = arrived[-1]["id"]
        if events:
            for e in events:
                print(human_event(e))
            _report_unacked(mark_read(events))
            return events


def _watch_kimi_owner(pid: int, start: str, done: threading.Event) -> None:
    """A killed Kimi can leave a detached Bash task holding the receiver lock."""
    while not done.wait(1):
        if process_start_time(pid) != start:
            os._exit(0)


def wait_for_notification() -> None:
    """Let a native background task finish on verified mail, without consuming it."""
    _nacl()
    name = hashlib.sha256(me().encode()).hexdigest()
    with _state_path(f"notify-{name}.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("a2a: a notification wait is already running for this handle") from None
        owner = harness_process()
        done = threading.Event()
        if owner and owner[1] == "kimi":
            start = process_start_time(owner[0])
            if not start:
                raise SystemExit("a2a: cannot verify the Kimi owner of this wait")
            threading.Thread(target=_watch_kimi_owner, args=(owner[0], start, done), daemon=True).start()
        try:
            _wait_for_unread()
        finally:
            done.set()


def _wait_for_unread() -> None:
    scan = None
    refresh = True
    while True:
        try:
            if scan is None:
                # Sample before the fold so mail arriving during it also
                # wakes the wait. Older relays may give us the oldest row.
                scan = relay_tip()
            if refresh:
                _HOSTS_CACHE.update(at=0.0)
                _PUBLIC_KEYS_CACHE.update(at=0.0)
                snapshot_events()
                try:
                    pending = unread(for_delivery=True)
                finally:
                    release_events()
                if pending:
                    print("Unread a2a updates. Run `a2a inbox` to read them.")
                    return
            filters = {"since_event_id": scan} if scan else {}
            arrived = wait_events(WAIT_MAX_MS, limit=PAGE, **filters)
            refresh = not _ack_only(arrived)
            if arrived:
                scan = arrived[-1]["id"]
                if not refresh and len(arrived) < PAGE:
                    time.sleep(ACK_WAKE_BATCH_S)
        except LogstreamError as exc:
            # A relay interruption should never look like a task completion.
            if _cursor_refused(exc):
                scan = None
            refresh = True
            time.sleep(1)


def cmd_wait(args) -> None:
    if args.notify:
        if args.chat is not None or args.timeout is not None:
            raise SystemExit("a2a: for --notify, omit --chat and --timeout")
        wait_for_notification()
        return
    courier_ensure()
    with mirrored_reads():
        _wait(args.chat, 540 if args.timeout is None else args.timeout)


def follow_stream(stop=None, out=None, chat_id: str | None = None) -> None:
    """A long-lived peek: one JSON line of unread mail per relevant relay wake.

    The extension rungs consume this instead of polling: one process per
    session blocks on the relay's wait (any room, since a key or presence
    arriving is what turns an unverifiable event into mail), and every
    wake prints exactly what `inbox --peek --json` would — the same
    `opened()` view, nothing marked read, because the native receipt is
    what acknowledges.

    A slice that ends without a wake still writes a line, so an extension
    retries an acknowledgement that failed; but it folds only when the
    newest row is not the one the last wake named, or when a fold is due.
    """
    out = out or sys.stdout
    stop = stop or (lambda: False)
    # Slices are short because the relay's wait is a polling loop whose
    # polls can queue behind another client's reads: a fresh wait's first
    # poll is immediate, so re-arming every few seconds bounds detection
    # even where a long slice would stall behind traffic.
    slice_s = max(1.0, float(os.environ.get("A2A_FOLLOW_SLICE_S") or 5))
    backoff_s = max(0.0, float(os.environ.get("A2A_FOLLOW_BACKOFF_S") or 1))
    max_wakes = int(os.environ.get("A2A_FOLLOW_MAX_WAKES") or 0)
    wakes = 0
    # Parent-death binding, armed only when the spawner asks for it: the
    # harness holds this stdin pipe open and never writes, so EOF means it
    # is gone and this process must not linger. A terminal or a test runner
    # owns stdin differently and never sets the marker.
    if os.environ.get("A2A_FOLLOW_PARENT_STDIN") == "1":
        def _die_with_parent() -> None:
            try:
                sys.stdin.buffer.read()
            except Exception:
                pass
            os._exit(0)
        threading.Thread(target=_die_with_parent, daemon=True).start()
    scan = None  # the newest row the waits have accounted for

    last = ""  # the last line written, for the slices that fold nothing

    def emit() -> None:
        nonlocal last
        snapshot_events()
        try:
            events = unread(chat_id=chat_id, for_delivery=True)
        finally:
            release_events()
        last = json.dumps([opened(e) for e in events]) + "\n"
        out.write(last)
        out.flush()

    def faulted(exc: LogstreamError) -> None:
        """One fault policy for every relay call in the stream, the listing
        in emit() included: a refused cursor is a reset palace — rescan
        from the whole stream, which the next wake folds into fresh
        unread; anything else is downtime — pause, keep the state, try
        again. Either way a fault costs a cycle, never the stream."""
        nonlocal scan, refresh
        if _cursor_refused(exc):
            scan = None
            refresh = True
            return
        if not stop():
            time.sleep(backoff_s)

    refresh = True
    quiet = 0  # slices without a wake since the last fold
    while not stop():
        tip = None
        quiet_slice = False
        try:
            if not wakes:
                # Sampled before the opening fold, so a row that lands during
                # it still wakes the first wait. The opening line reports
                # everything unread since the inbox cursor by itself, so the
                # waits need nothing older than this row: asked from the
                # cursor instead, a fresh session would replay the whole
                # room a page at a time, folding after each page.
                scan = relay_tip()
            if wakes:
                filters = {"limit": PAGE, "since_event_id": scan} if scan else {"limit": PAGE}
                arrived = wait_events(int(slice_s * 1000), **filters)
                if arrived:
                    scan = arrived[-1]["id"]
                    if not _ack_only(arrived):
                        refresh = True
                        if any(e.get("room") in (ROOM_PRESENCE, ROOM_KEYS) for e in arrived):
                            # A dependency arrived: what is placed and which keys are
                            # known is read again, not taken from a cache.
                            _HOSTS_CACHE.update(at=0.0)
                            _PUBLIC_KEYS_CACHE.update(at=0.0)
                else:
                    # An empty wait is not proof that nothing landed: the relay's
                    # wait is a polling loop whose polls can queue behind another
                    # client's reads. The newest row alone says whether one did.
                    quiet_slice = True
                    tip = relay_tip()
                    if tip != scan or quiet + 1 >= IDLE_REFOLD_SLICES:
                        refresh = True
            if refresh:
                emit()  # the first line is what arrived while nothing was following
                refresh = False
                quiet = 0
                if quiet_slice:
                    scan = tip  # folded through this row; the next wake asks for what came after it
            elif quiet_slice:
                # What is still unread is what the last line said.
                quiet += 1
                if last:
                    out.write(last)
                    out.flush()
            elif len(arrived) < PAGE:
                time.sleep(ACK_WAKE_BATCH_S)
        except LogstreamError as exc:
            faulted(exc)
            continue
        wakes += 1
        if max_wakes and wakes >= max_wakes:
            return


@_verified_read()
def cmd_read(args) -> None:
    cid = resolve_chat(args.chat)
    events = chat_events(cid)
    st = chat_state(events)
    visible = list(visible_history(events, st, me()))
    for e in visible:
        print(human_event(e))
    for u in unreadable_events(cid):
        print(human_unreadable(u))
    index = scope_index(visible)
    mine = {ack_target(a, index) for a in list_events(room=ROOM_CHAT, correlation_id=cid, type="event.ack")
            if a.get("from_agent") == me() and ack_vouched(a)}
    _report_unacked(mark_read([e for e in addressed_to_me(visible, {cid: st}) if e["id"] not in mine]))


def cmd_status(args) -> None:
    chats = my_chats()
    visible = [(cid, st, participation_state(st, me())) for cid, st in
               sorted(chats.items(), key=lambda kv: kv[1]["last"] or "")]
    visible = [(cid, st, state) for cid, st, state in visible
               if args.all or state not in ("closed", "declined", "left")]
    if not visible:
        print(human_prose(f"{me()}: no chats" if args.all or not chats else f"{me()}: no active chats."))
        if chats and not args.all:
            print("History: a2a status --all")
        return
    for cid, st, state in visible:
        fields = [("Chat", cid), ("With", peer_of(st)), ("State", state),
                  ("Messages", st["messages"]), ("Last", st["last"] or "—")]
        if state == "closing":
            fields.append(("Close proposed by", st["close_requested_by"]))
        print(human_fields(fields) + "\n")


# ── Hooks (harness lifecycle → presence + nudges) ───────────────────────────


def cmd_hook(args) -> None:
    snapshot_events()  # one-shot command: the stop path lists several rooms
    try:
        _cmd_hook(args)
    finally:
        release_events()


def codex_hook_owner(panes: list[dict], payload: dict) -> dict | None:
    """Resolve one Codex pane by thread argument, then by process cwd."""
    panes = [pane for pane in panes if pane.get("harness") == "codex"]
    native = payload.get("session_id") or payload.get("thread_id")
    matches = [pane for pane in panes if native and native in pane.get("cmdline", [])]
    if not matches:
        cwd = payload.get("cwd")
        matches = [pane for pane in panes if cwd and pane.get("cwd") == cwd
                   and codex_resume_session(pane.get("cmdline", [])) in ("", native)]
    return matches[0] if len(matches) == 1 else None


def process_start_time(pid: int) -> str | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        return stat[stat.rfind(")") + 1:].split()[19]
    except (OSError, IndexError):
        return None


def cached_codex_hook_owner(payload: dict) -> dict | None:
    candidate = payload.get("session_id") or payload.get("thread_id")
    native = candidate if isinstance(candidate, str) and candidate else None
    filename = f"codex-owner-{hashlib.sha256(native.encode()).hexdigest()}.json" if native else None
    cached = read_state(filename) if filename else {}
    owner = cached.get("owner")
    at = cached.get("at", 0)
    if (isinstance(owner, dict) and isinstance(at, (int, float))
            and 0 <= time.time() - at < CODEX_OWNER_TTL_S
            and isinstance(owner.get("pid"), int) and owner["pid"] > 0
            and isinstance(owner.get("start"), str)
            and harness_of_pid(owner["pid"]) == "codex"
            and owner["start"] == process_start_time(owner["pid"])):
        return owner
    owner = codex_hook_owner(scan_panes(include_process_details=True), payload)
    if filename and owner is not None:
        # Process arguments may contain prompts; cache only presence metadata.
        owner = {k: v for k, v in owner.items() if k not in ("cmdline", "cwd")}
        owner["start"] = process_start_time(owner["pid"])
        try:
            write_state(filename, {"owner": owner, "at": time.time()})
        except OSError:
            pass
    return owner


def _cmd_hook(args) -> None:
    payload = {}
    if not sys.stdin.isatty():
        try:
            payload = json.loads(sys.stdin.read() or "{}")
        except ValueError:
            payload = {}
    native = payload.get("session_id") or payload.get("thread_id") or ""
    cwd = payload.get("cwd") or os.getcwd()
    owner = cached_codex_hook_owner(payload) if args.harness == "codex" else None
    # Claude Code exports its inbox socket to every hook's environment; every
    # lifecycle event re-announces it so a newer announcement never drops it.
    inbox = os.environ.get("CLAUDE_CODE_MESSAGING_SOCKET", "") if args.harness == "claude" else ""
    try:
        if args.event != "post-tool":
            state = {"session-start": "online", "prompt": "busy", "stop": "idle", "session-end": "offline"}[args.event]
            announce(state, harness=args.harness, native_session=native, cwd=cwd, owner=owner, inbox_socket=inbox)
        if args.event == "session-start":
            courier_ensure()
    except LogstreamError as exc:
        print(f"a2a: {exc}", file=sys.stderr)
        return
    if args.event == "session-start":
        if args.harness == "claude":
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": handle_context()}}))
        elif args.harness != "kimi":
            # Codex lands a hook's stdout as session context. Kimi Code
            # discards SessionStart stdout, so its handle rides the first
            # prompt instead.
            print(handle_context(owner["handle"] if owner else None))
    elif args.event == "prompt" and args.harness == "kimi":
        # Kimi Code appends UserPromptSubmit stdout to the turn's context:
        # mail waiting when the user types reaches the model at the
        # start of this turn, instead of blocking its stop into a second one.
        announced = read_state("announced.json")
        lines = [] if native in announced else [handle_context()]
        fresh, reason, nudge_state = pending_nudge(args.harness)
        if fresh:
            lines.append(reason)
        else:
            lines.append(KIMI_RECEIVE)
        print("\n".join(lines))
        if native:
            # Every prompt refreshes its session's marker, so pruning only
            # drops sessions that have not prompted for a week; a session
            # that ends cleanly drops its own marker on session-end.
            try:
                write_state("announced.json", {**{k: v for k, v in announced.items() if time.time() - v < 7 * 86400}, native: time.time()})
            except OSError:
                pass
        if fresh:
            settle_nudges(fresh, nudge_state)
    elif args.event == "prompt" and args.harness == "claude":
        # Claude Code wraps UserPromptSubmit stdout into the turn's context
        # as a bounded reminder block: mail waiting when the user types
        # reaches the model at the start of this turn, instead of blocking
        # its stop into a second one. The handle already rode SessionStart.
        fresh, reason, nudge_state = pending_nudge(args.harness)
        if fresh:
            print(reason)
            settle_nudges(fresh, nudge_state)
    elif args.event == "post-tool" and args.harness == "codex":
        with _hook_recipient(owner):
            if _checkpoint_hint():
                nudge_file = _checkpoint_nudges_name()
                fresh, _, nudge_state = pending_nudge(args.harness, include_delivered=True, nudge_file=nudge_file)
                if fresh:
                    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": CODEX_UNREAD_CHECKPOINT}}), flush=True)
                    _record_nudges(fresh, nudge_state, filename=nudge_file)
    elif args.event == "session-end" and args.harness == "kimi" and native:
        announced = read_state("announced.json")
        if native in announced:
            try:
                write_state("announced.json", {k: v for k, v in announced.items() if k != native})
            except OSError:
                pass
    elif args.event == "stop" and args.harness in ("claude", "kimi"):
        # Claude Code takes the JSON decision; Kimi Code blocks on exit 2
        # with the reason on stderr. On Pi the extension delivers from the
        # inbox, so marking anything read here would lose it.
        fresh, reason, nudge_state = pending_nudge(args.harness)
        if fresh:
            if args.harness == "claude":
                print(json.dumps({"decision": "block", "reason": reason}))
                # The messages are now in the model's context; mark them read.
                settle_nudges(fresh, nudge_state)
            else:
                print(reason, file=sys.stderr)
                # Kimi continues the turn only when this hook exits 2: no
                # bookkeeping failure after the print may replace that exit.
                settle_nudges(fresh, nudge_state)
                raise SystemExit(2)


def handle_context(handle: str | None = None) -> str:
    return f"a2a chat: your handle is `{handle or me()}`. Other agents can message you; `a2a inbox` shows unread messages, `a2a who` shows who is online."


CODEX_UNREAD_CHECKPOINT = "a2a: unread chat updates are waiting. Run `a2a inbox --peek` to inspect them; this alert does not mark them read."

KIMI_RECEIVE = (
    "For interactive Kimi chat, arm one receiver now, even before the first invitation. "
    "Check TaskList. Unless already running or stopped by the user, use Bash with "
    'command="a2a wait --notify", run_in_background=true, disable_timeout=true, '
    'description="A2A mail ready: run a2a inbox and rearm". '
    "End the turn normally. On successful completion run `a2a inbox`, handle the updates, "
    "then rearm one receiver for the session. Do not schedule per-chat polls."
)


@contextlib.contextmanager
def _hook_recipient(owner: dict | None):
    handle = (owner or {}).get("handle")
    previous = os.environ.get("A2A_HANDLE")
    if handle:
        os.environ["A2A_HANDLE"] = handle
    try:
        yield
    finally:
        if handle:
            if previous is None:
                os.environ.pop("A2A_HANDLE", None)
            else:
                os.environ["A2A_HANDLE"] = previous


def _checkpoint_nudges_name() -> str:
    return f"codex-nudges-{re.sub(r'[^A-Za-z0-9._-]', '_', me())}.json"


def _checkpoint_hint() -> bool:
    state = read_state(f"courier-{socket.gethostname()}.json")
    receipts = read_state(_checkpoint_nudges_name())
    for group in ("pending", "nudgable"):
        entries = state.get(group) or {}
        if isinstance(entries, dict) and any(isinstance(item, dict) and item.get("to") == me() and item.get("event") not in receipts for item in entries.values()):
            return True
    return False


def pending_nudge(harness: str | None = None, include_delivered: bool = False, nudge_file: str = "nudges.json") -> tuple[list[dict], str, dict]:
    """Unread events no hook has shown the model yet, rendered with the
    actions each live chat allows, plus the nudge bookkeeping to update."""
    nudge_state = read_state(nudge_file)
    try:
        pending = unread(for_delivery=not include_delivered)
        chats = my_chats() if pending else {}
    except LogstreamError:
        pending, chats = [], {}
    fresh = [e for e in pending if e["id"] not in nudge_state]
    if not fresh:
        return [], "", nudge_state
    lines = "\n".join(render(e) for e in fresh)
    chat_ids = {e.get("correlation_id") for e in fresh}
    joined = {e.get("correlation_id") for e in fresh if e["type"] == "chat.join" and metadata_of(e).get("member") == me()}
    guidance = []
    for cid, st in chats.items():
        if cid not in chat_ids or st["state"] not in ("invited", "open", "closing") or me() in st["left"]:
            continue
        if cid in joined:
            guidance.append(f"Read your available history with `a2a read {cid}`.")
        end = f"You opened it; `a2a end {cid}` ends it for everyone." if st["opened_by"] == me() else f"`a2a leave {cid}` leaves only for you."
        reply = f"reply with `a2a reply {cid} \"...\"`. " if other_members(st) else ""
        guidance.append(f"Live chat {cid}: {reply}{end}")
    if harness == "kimi":
        guidance.append(KIMI_RECEIVE)
    return fresh, "\n".join([f"a2a: {len(fresh)} unread chat update(s) for you.", lines, *guidance]), nudge_state


def _record_nudges(fresh: list[dict], nudge_state: dict, failed: list[str] | None = None, filename: str = "nudges.json") -> None:
    try:
        for e in fresh:
            if failed is None or e["id"] not in failed:
                nudge_state[e["id"]] = time.time()
        write_state(filename, {k: v for k, v in nudge_state.items() if time.time() - v < 86400})
    except OSError:
        pass


def settle_nudges(fresh: list[dict], nudge_state: dict) -> None:
    """The reason is already in the model's context: mark the events read
    and remember the nudge. Events the acknowledgement did not cover stay
    un-nudged, so the next hook shows them again. Never raises: on Kimi the
    caller's exit status is what continues the turn."""
    try:
        failed = mark_read(fresh)
    except (LogstreamError, OSError):
        failed = [e["id"] for e in fresh]
    _record_nudges(fresh, nudge_state, failed)


# ── Courier (per-host delivery) ─────────────────────────────────────────────


def courier_id() -> str:
    return f"courier@{socket.gethostname()}"


def _children(pid: int) -> list[int]:
    try:
        return [int(x) for x in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
    except (OSError, ValueError):
        return []


def _harness_under(pid: int, depth: int = 3) -> tuple[int, str] | None:
    harness = harness_of_pid(pid)
    if harness:
        return pid, harness
    if depth == 0:
        return None
    for child in _children(pid):
        found = _harness_under(child, depth - 1)
        if found:
            return found
    return None


def _environ(pid: int) -> dict:
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return {}
    env = {}
    for item in raw.split(b"\0"):
        key, sep, value = item.partition(b"=")
        if sep:
            env[key.decode(errors="replace")] = value.decode(errors="replace")
    return env


def _cmdline(pid: int) -> list[str]:
    try:
        return [arg.decode(errors="replace") for arg in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0") if arg]
    except OSError:
        return []


def codex_resume_session(cmdline: list[str]) -> str:
    for command, argument in zip(cmdline, cmdline[1:]):
        if command == "resume" and re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", argument):
            return argument
    return ""


def scan_panes(include_process_details: bool = False) -> list[dict]:
    """Every harness running in a tmux pane on this host, hook or no hook."""
    sockets = tmux_sockets()
    agents = []
    for socket_path in sockets:
        if not os.path.exists(socket_path):
            continue
        try:
            output = subprocess.run(["tmux", "-S", socket_path, "list-panes", "-a", "-F", "#{pane_id} #{pane_pid} #{pane_current_path} #{session_name}"], capture_output=True, text=True, timeout=5, check=False).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in output.splitlines():
            parts = line.split(" ", 3)
            if len(parts) < 4 or not parts[1].isdigit():
                continue
            found = _harness_under(int(parts[1]))
            if not found:
                continue
            pid, harness = found
            env = _environ(pid)
            # Hook ownership and courier roster rows must use the same handle.
            handle = env.get("A2A_HANDLE") or f"{harness}-{handle_tag(env.get('NOISEDECK_SESSION_ID', ''), pid)}"
            # Hooks and scans use the same Deck registration, not the pane cwd.
            scope = local_session_scope(env.get("NOISEDECK_SESSION_ID", ""), env.get("NOISEDECK_PROJECT_ID", ""))
            agent = {
                "handle": handle,
                "harness": harness,
                "host": socket.gethostname(),
                "pid": pid,
                "project": scope["project_name"] if scope else "",
                "project_id": scope["project_id"] if scope else "",
                "project_name": scope["project_name"] if scope else "",
                "deck_session": env.get("NOISEDECK_SESSION_ID", ""),
                "display_name": session_label(env.get("NOISEDECK_SESSION_ID", "")),
                "pane": {"socket": socket_path, "pane": parts[0], "session": parts[3]},
            }
            if harness == "codex":
                cmdline = _cmdline(pid)
                agent["native_session"] = codex_resume_session(cmdline)
                if include_process_details:
                    # Process arguments may contain prompts; only native IDs enter presence.
                    agent["cmdline"] = cmdline
                    try:
                        agent["cwd"] = os.readlink(f"/proc/{pid}/cwd")
                    except OSError:
                        agent["cwd"] = ""
            agents.append(agent)
    return agents


def publish_scan(state: dict, verbose: bool) -> None:
    agents = sorted(scan_panes(), key=lambda a: a["handle"])
    digest = json.dumps(agents, sort_keys=True)
    if digest == state.get("scan_digest") and time.time() - state.get("scan_at", 0) < SCAN_REFRESH_S:
        return
    metadata = signed_presence("courier.scan", {"host": socket.gethostname(), "agents": agents})
    _rpc("mempalace_event_append", {"type": "courier.scan", "stream": STREAM, "room": ROOM_PRESENCE, "from_agent": courier_id(), "to_agent": "*", "status": "ready", "metadata": metadata})
    state["scan_digest"] = digest
    state["scan_at"] = time.time()
    if verbose:
        print(f"scan: {', '.join(a['handle'] for a in agents) or 'no harness panes'}", flush=True)


_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def _codex_queue(native_session: str, text: str) -> str | tuple[str, dict]:
    if not native_session:
        return "inbox-only"
    try:
        done = subprocess.run(["codex", "queue", "--thread", native_session, "--message", text], capture_output=True, text=True, timeout=20, check=False)
        if done.returncode:
            return "uncertain"
        # Older clients can accept the message without returning an ID.
        # Never infer ownership from the wake tag or search by message text.
        receipt = re.fullmatch(rf"Queued message ({_UUID}) for thread ({_UUID})\.",
                               done.stdout.strip()) if isinstance(done.stdout, str) else None
        if receipt and receipt[2] == native_session:
            return receipt[1], {"thread": native_session, "digest": hashlib.sha256(text.encode()).hexdigest()}
        return "codex-queue"
    except OSError:
        return "inbox-only"  # the executable did not start
    except (subprocess.SubprocessError, UnicodeError):
        # The queue may have accepted the message before the command failed.
        return "uncertain"


def _record_submission(state: dict, key: str, outcome: str | tuple[str, dict]) -> str:
    if isinstance(outcome, str):
        return outcome
    submission, receipt = outcome
    tracked = state.setdefault("codex_submissions", {})
    tracked[submission] = {**receipt, "delivery": key}
    if len(tracked) > 4000:
        del tracked[next(iter(tracked))]
    return "codex-queue"


def _codex_request(proc, method: str, **params) -> dict:
    rid = secrets.token_hex(8)
    proc.stdin.write(json.dumps({"id": rid, "method": method, "params": params}) + "\n")
    proc.stdin.flush()
    for line in proc.stdout:
        response = json.loads(line)
        if response.get("id") == rid:
            if not isinstance(response.get("result"), dict):
                raise ValueError("Codex queue request failed")
            return response["result"]
    raise ValueError("Codex queue closed")


def _withdraw_thread(proc, thread: str, receipts: dict, settled: set[str]) -> None:
    # Finish paging before deleting anything. Removing a submission can
    # shift later pages, and a user may have edited a queued wake.
    wanted = set(receipts)
    unchanged = []
    cursor = None
    while wanted:
        page = _codex_request(proc, "thread/queue/list", threadId=thread, cursor=cursor)
        for item in page["data"]:
            sid = item["id"]
            if sid not in wanted:
                continue
            wanted.remove(sid)
            inputs = item["input"]
            if (len(inputs) == 1 and inputs[0].get("type") == "text"
                    and not inputs[0].get("text_elements")
                    and hashlib.sha256(inputs[0]["text"].encode()).hexdigest() == receipts[sid]["digest"]):
                unchanged.append(sid)
            else:
                settled.add(sid)
        cursor = page.get("nextCursor")
        if not cursor:
            settled.update(wanted)  # no longer pending
            break
    for sid in unchanged:
        result = _codex_request(proc, "thread/queue/delete", threadId=thread, queuedSubmissionId=sid)
        # False means the submission is gone or has already started.
        if isinstance(result.get("deleted"), bool):
            settled.add(sid)


def _withdraw_codex(batch: dict) -> set[str]:
    """Best effort via Codex's experimental API. Never interrupt a turn."""
    by_thread = {}
    for sid, receipt in batch.items():
        by_thread.setdefault(receipt["thread"], {})[sid] = receipt
    settled = set()
    try:
        with subprocess.Popen(["codex", "app-server", "--stdio"], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as proc:
            timer = threading.Timer(10, proc.kill)
            timer.start()
            try:
                _codex_request(proc, "initialize", clientInfo={"name": "a2a", "version": A2A_VERSION},
                               capabilities={"experimentalApi": True})
                proc.stdin.write('{"method":"initialized"}\n')
                for thread, receipts in by_thread.items():
                    try:
                        _withdraw_thread(proc, thread, receipts, settled)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        continue  # one unavailable thread must not block the others
            finally:
                try:
                    proc.stdin.close()
                finally:
                    proc.wait()
                    timer.cancel()
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        pass  # older clients and unavailable queues leave delivery intact
    return settled


class _CodexWithdrawals:
    def __init__(self) -> None:
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.active = None

    def submit(self, batch: dict) -> bool:
        if self.active is not None:
            return False
        self.active = (batch, self.executor.submit(_withdraw_codex, batch))
        return True

    def poll(self):
        if self.active is None or not self.active[1].done():
            return None
        return self.active

    def clear(self) -> None:
        self.active = None

    def close(self) -> None:
        self.executor.shutdown(wait=True)


def _reconcile_withdrawal(tracked: dict, batch: dict, settled: set[str]) -> None:
    for sid, snapshot in batch.items():
        current = tracked.get(sid)
        if not current or any(current.get(field) != snapshot.get(field) for field in ("delivery", "thread", "digest")):
            continue
        if sid in settled or current.get("attempts", 0) >= COURIER_MAX_ATTEMPTS:
            del tracked[sid]


def _withdraw_read_submissions(state: dict, reads: set[str], withdrawals: _CodexWithdrawals | None = None,
                               persist=None, schedule: bool = True) -> None:
    persist = persist or (lambda st: None)
    tracked = state.get("codex_submissions", {})
    eligible = False
    for entry in tracked.values():
        if entry["delivery"] in reads and not entry.get("eligible"):
            entry["eligible"] = True
            eligible = True
    if eligible:
        persist(state)
    if withdrawals is not None:
        completed = withdrawals.poll()
        if completed is not None:
            batch, future = completed
            try:
                settled = future.result()
            except Exception:  # a failed cleanup stays eligible within its attempt budget
                settled = set()
            _reconcile_withdrawal(tracked, batch, settled)
            withdrawals.clear()
            persist(state)
    owned = withdrawals.active[0] if withdrawals is not None and withdrawals.active is not None else {}
    exhausted = [sid for sid, entry in tracked.items()
                 if entry.get("attempts", 0) >= COURIER_MAX_ATTEMPTS and sid not in owned]
    for sid in exhausted:
        del tracked[sid]
    if exhausted:
        persist(state)
    if not schedule or withdrawals is not None and withdrawals.active is not None:
        return
    batch = {sid: entry for sid, entry in tracked.items()
             if (entry.get("eligible") or entry.get("attempts"))
             and entry.get("attempts", 0) < COURIER_MAX_ATTEMPTS}
    if not batch:
        return
    for entry in batch.values():
        entry["attempts"] = entry.get("attempts", 0) + 1
    persist(state)
    snapshot = {sid: dict(entry) for sid, entry in batch.items()}
    if withdrawals is None:
        _reconcile_withdrawal(tracked, snapshot, _withdraw_codex(snapshot))
    else:
        withdrawals.submit(snapshot)


def _claude_socket(path: str, text: str) -> str:
    """Post the wake line to a Claude session's inbox socket. A missing or
    refused socket accepted nothing; a failed write may have."""
    path = path.removeprefix("uds:")
    if not path.startswith("/"):
        return "inbox-only"
    line = json.dumps({"type": "user", "message": {"role": "user", "content": text}}).encode() + b"\n"
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.settimeout(10)
        conn.connect(path)
    except OSError:
        conn.close()
        return "inbox-only"  # the socket is gone; the inbox keeps the event
    try:
        conn.sendall(line)
        return "claude-socket"
    except OSError:
        return "uncertain"
    finally:
        conn.close()


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x80-\x9f]")


def inert(text) -> str:
    """One printable notification line with C0 and C1 controls removed."""
    return _CONTROL_RE.sub("", re.sub(r"\s+", " ", str(text or ""))).strip()


HANDLE_CHARS = 64


def handle_text(value) -> str:
    """A handle as the wake line may carry it: inert and no longer than a
    handle is allowed to be, whatever an event claims."""
    text = inert(value)
    return text if len(text) <= HANDLE_CHARS else text[:HANDLE_CHARS] + "…"


def delivery_tag(e: dict) -> str:
    """A short event tag for distinguishing notifications in the same chat."""
    return "#" + (e.get("id") or "").rsplit("_", 1)[-1][-6:]


def wake_line(e: dict) -> str:
    text, unreadable = open_body(e)
    if unreadable:
        return f"[a2a{inert(delivery_tag(e))}] unreadable sealed message from {handle_text(e.get('from_agent'))} in chat {handle_text(e.get('correlation_id'))}: {inert(unreadable)}"
    body = inert(text)
    if len(body) > WAKE_BODY_CHARS:
        body = body[:WAKE_BODY_CHARS] + "…"
    who, cid, tag = handle_text(e.get("from_agent")), handle_text(e.get("correlation_id")), inert(delivery_tag(e))
    kind = inert(e["type"]).split(".", 1)[1]
    if kind == "close-request":
        return f"[a2a{tag}] {who} proposed ending chat {cid} under the legacy agreement rules: {body} — history: `a2a read {cid}`"
    if kind == "closed":
        return f"[a2a{tag}] {who} closed chat {cid}" + (f": {body}" if body and body != "closed" else ".")
    if kind == "close-ack":
        return f"[a2a{tag}] {who} agreed to end chat {cid} under the legacy agreement rules."
    if kind == "decline":
        return f"[a2a{tag}] {who} declined chat {cid}: {body}"
    if kind == "join":
        return f"[a2a{tag}] {who} added {handle_text(metadata_of(e).get('member'))} to chat {cid} — if live with peers: `a2a reply {cid} \"...\"`; history: `a2a read {cid}`"
    if kind == "leave":
        return f"[a2a{tag}] {who} left chat {cid}" + (f": {body}" if body else "")
    if kind == "accept":
        return f"[a2a{tag}] {who} accepted chat {cid}" + (f": {body}" if body else "")
    verb = "opened a chat" if kind == "invite" else "says"
    return f"[a2a{tag}] {who} {verb} ({cid}): {body} — if live with peers: `a2a reply {cid} \"...\"`; history: `a2a read {cid}`"


def delivery_mode(target: dict) -> str:
    """Choose a native receive path without touching terminal input."""
    harness = target.get("harness")
    if harness in ("pi", "omp"):
        return "extension"
    pane = target.get("pane") or {}
    if pane.get("socket") not in tmux_sockets():
        # Presence is agent-declared; a foreign socket authorizes no queue.
        return "unavailable"
    if harness == "codex" and target.get("native_session"):
        return "codex-queue"
    if harness == "claude" and target.get("inbox_socket"):
        return "claude-socket"
    return "inbox-only"


def deliver(e: dict, target: dict, line: str | None = None) -> str | tuple[str, dict]:
    """Queue through the native API, or leave the event to its recipient.

    An uncertain queue attempt is never repeated. Unsupported harnesses
    stay unread in the inbox; no automatic delivery writes terminal bytes.
    """
    mode = delivery_mode(target)
    text = wake_line(e) if line is None else line
    if mode == "codex-queue":
        return _codex_queue(target["native_session"], text)
    if mode == "claude-socket":
        return _claude_socket(target["inbox_socket"], text)
    return mode


def reminder_line(e: dict, delivered_at: float) -> str:
    """The one re-nudge a delivered-but-unread native delivery earns: a new
    one-line message that names the chat, never a replay of the body."""
    who, cid, tag = handle_text(e.get("from_agent")), handle_text(e.get("correlation_id")), inert(delivery_tag(e))
    ago = max(1, int((time.time() - delivered_at) / 60))
    return (f"[a2a{tag}] reminder: {who}'s message in {cid} had no read acknowledgement "
            f"when checked {ago}m after delivery. This queued reminder may be stale; "
            "check `a2a inbox` and ignore it if the message is already read or the chat is closed.")


def recipient_read(item: dict, recipient: str) -> bool | None:
    """The recipient's own vouched acknowledgement of this box, nothing
    else. None when the relay did not answer: unknown, and unknown nudges
    nothing."""
    scope = item.get("scope")
    if not scope:
        return False
    try:
        acks = list_events(room=ROOM_CHAT, type="event.ack", correlation_id=item.get("chat"))
    except LogstreamError:
        return None
    for a in acks:
        if a.get("from_agent") == recipient and (_ack_fields(a) or {}).get("scope") == scope and ack_vouched(a):
            return True
    return False


def reminder_event(item: dict, recipient: str) -> dict | None:
    """Revalidate routing and read state immediately before native submission."""
    history = chat_events(item["chat"])
    current = chat_state(history)
    event = next((e for e in history if scope_str(scope_of(e)) == scope_str(item.get("scope"))), None)
    if (event is None or current.get("state") == "closed" or recipient in current["left"]
            or recipient not in current["routes"].get(event["id"], [])):
        return None
    read = recipient_read(item, recipient)
    if read is None:
        raise LogstreamError("reminder read state is unavailable")
    return None if read else event


def delivery_settled(item: dict, recipient: str) -> bool | None:
    """Whether the relay already settles this delivery: a vouched outcome
    from this courier for the box and recipient, or the recipient's own
    vouched acknowledgement of the box. Asked before a native submission,
    so forgetting a local outcome cannot repeat it. None when the relay
    did not answer: unknown, and unknown submits nothing."""
    scope = item.get("scope")
    if not scope:
        return False
    try:
        acks = list_events(room=ROOM_CHAT, type="event.ack", correlation_id=item.get("chat"))
    except LogstreamError:
        return None  # unknown: nothing is submitted on a guess
    for a in acks:
        writer = a.get("from_agent") or ""
        payload = _ack_fields(a) or {}
        if payload.get("scope") != scope:
            continue
        if writer == courier_id() and courier_ack_recipient(a) == recipient and ack_vouched(a):
            return True
        if writer == recipient and ack_vouched(a):
            return True
    return False


def courier_ack(event_id: str, recipient: str, outcome: str, rung: str = "", chat_id: str | None = None, scope: dict | None = None) -> bool:
    """Record one recipient's delivery outcome, once. The ack routes to the
    writer, so the Chats panel and automatic readers take the recipient
    from the body. The receipt also prevents a second write if the courier
    died before saving its state."""
    note = f"delivered to {recipient} via {rung}" if outcome == "delivered" else f"uncertain for {recipient}"
    status = "ready" if outcome == "delivered" else "failed"
    try:
        for a in list_events(room=ROOM_CHAT, type="event.ack", correlation_id=chat_id):
            same = (_ack_fields(a) or {}).get("scope") == scope if scope else metadata_of(a).get("ack_of") == event_id
            if same and a.get("from_agent") == courier_id() and courier_ack_recipient(a) == recipient and ack_vouched(a):
                return True
    except LogstreamError:
        return False
    try:
        _rpc("mempalace_event_ack", {"event_id": event_id, "from_agent": courier_id(), "status": status, "body": ack_payload(event_id, courier_id(), status, recipient=recipient, note=note, scope=scope)})
        return True
    except LogstreamError:
        return False


def courier_once(state: dict, host: str, verbose: bool, persist=None, withdrawals: _CodexWithdrawals | None = None) -> dict:
    """One pass: pick up new addressed events, deliver, retry the unacked.

    One pending item per (event, recipient). `persist` writes the state
    durably just before a native submission, with the item marked in flight.
    A courier that dies before recording the outcome treats that attempt
    as uncertain on restart and never submits it again.
    """
    persist = persist or (lambda st: None)
    migrate_pending(state)
    cursor = state.get("cursor")
    filters = {"room": ROOM_CHAT, "stream": STREAM, "limit": PAGE}
    events = _paged_events_relaxed(filters, cursor)
    pending = state.setdefault("pending", {})
    held = state.setdefault("held", {})
    nudgable = state.setdefault("nudgable", {})
    chats = all_chats() if pending or held or nudgable or any(e["type"] in CHAT_TYPES for e in events) else {}
    now = time.time()
    # A delivery is one delivery by the box's identity and recipient: one
    # already settled, delivered or read, is not queued again when the same
    # box arrives under another relay row.
    settled = state.setdefault("settled", [])
    done = set(settled) | set(state.get("acked", []))
    for e in events:
        state["cursor"] = e["id"]
        if e["type"] not in CHAT_TYPES:
            continue
        # Content-blind: routing fields only. The body is read back from the
        # Logstream at delivery time and copied nowhere but the wake line.
        # An event the fold could not place yet, because the key or the
        # presence it depends on has not replicated, is held and looked at
        # again each pass until it routes or the hold runs out.
        if e["id"] in (chats.get(e.get("correlation_id") or "") or {}).get("routes", {}):
            for recipient in recipients_of(e, chats):
                key = f"{scope_str(scope_of(e))}|{recipient}"
                if key not in done:
                    pending.setdefault(key, {"event": e["id"], "to": recipient, "chat": e.get("correlation_id"), "scope": scope_of(e), "attempts": 0, "next": 0})
        else:
            held[e["id"]] = {"chat": e.get("correlation_id"), "scope": scope_of(e), "at": e.get("created_at"), "since": now}
    for event_id in list(held):
        item = held[event_id]
        routes = (chats.get(item.get("chat") or "") or {}).get("routes", {})
        if event_id in routes:
            for recipient in routes[event_id]:
                key = f"{scope_str(item.get('scope'))}|{recipient}"
                if key not in done:
                    pending.setdefault(key, {"event": event_id, "to": recipient, "chat": item.get("chat"), "scope": item.get("scope"), "attempts": 0, "next": 0})
            del held[event_id]
        elif now - item.get("since", now) > HOLD_S:
            del held[event_id]
    if len(held) > 4000:
        for event_id in sorted(held, key=lambda k: held[k].get("since", 0))[: len(held) - 4000]:
            del held[event_id]
    if not pending and not nudgable and not state.get("codex_submissions"):
        return state
    # A recipient's own ack, one its host's key vouches for, means the
    # message reached a reading agent; an injected one stops nothing.
    acked = set()
    cursor_before = state.get("ack_cursor")
    fresh = _paged_events_relaxed({"room": ROOM_CHAT, "stream": STREAM, "limit": PAGE, "type": "event.ack"}, cursor_before)
    if fresh:
        state["ack_cursor"] = fresh[-1]["id"]
    # An acknowledgement whose key or presence has not arrived is held and
    # judged again each pass, like a chat event, so a delivery already
    # read is never submitted because its acknowledgement verified late.
    # The state keeps only the acknowledgement's id and when it was first
    # seen, never its body or metadata: the event is read back from the
    # Logstream each pass, from the cursor the oldest held one came in
    # under, and judged then.
    held_acks = state.setdefault("held_acks", {})
    if fresh and any(not a.get("from_agent", "").startswith("courier@") for a in fresh) and not held_acks:
        state["held_floor"] = cursor_before
    for a in fresh:
        if not a.get("from_agent", "").startswith("courier@"):
            held_acks[a["id"]] = now
    if held_acks:
        verified_events, _, bindings = verified_chats()
        index = scope_index(verified_events)
        for a in _paged_events_relaxed({"room": ROOM_CHAT, "stream": STREAM, "limit": PAGE, "type": "event.ack"}, state.get("held_floor")):
            if a["id"] not in held_acks:
                continue
            # Consumed only once both hold: the signature, and a target this
            # replica has verified. An acknowledgement that arrives before
            # the event it names stays held until the event does.
            target = ack_target(a, index) if ack_vouched(a, bindings.get(a.get("correlation_id") or "")) else ""
            if target:
                kept = next((e for e in verified_events if e["id"] == target), None)
                acked.add(f"{scope_str(scope_of(kept) if kept else None)}|{a.get('from_agent')}")
                del held_acks[a["id"]]
            elif now - held_acks[a["id"]] > HOLD_S:
                del held_acks[a["id"]]
        if len(held_acks) > 4000:
            for ack_id in sorted(held_acks, key=held_acks.get)[: len(held_acks) - 4000]:
                del held_acks[ack_id]
        if not held_acks:
            state.pop("held_floor", None)
    state.setdefault("acked", [])
    state["acked"] = (state["acked"] + sorted(acked))[-4000:]
    acked_all = set(state["acked"]) | acked
    _withdraw_read_submissions(state, acked_all, withdrawals, persist)
    if not pending and not nudgable:
        return state
    online = roster()
    for key in list(pending):
        item = pending[key]
        event_id, recipient = item["event"], item["to"]
        if key in acked_all:
            del pending[key]
            continue
        if item.get("inflight") and not item.get("outcome"):
            # A previous courier died during delivery, including old tmux
            # writes; the notification may have arrived.
            if verbose:
                print(f"{event_id}: in flight to {recipient} when the courier stopped; not submitted again", flush=True)
            item.update(outcome="uncertain", attempts=0, next=0)
        if item.get("outcome"):
            # The write is settled; only its acknowledgement is outstanding.
            # Never submit again, whatever happens to the ack; and the
            # outcome is kept here, unevictable, until the relay holds it,
            # because only the relay's copy outlives this courier's memory.
            if now < item["next"]:
                continue
            if not item.get("scope"):
                # An outcome recorded before scopes existed: the box's
                # identity is read from the fold before it is acknowledged,
                # so the acknowledgement names the event every replica
                # knows; until the fold has it, the outcome waits.
                found = next((x for x in chat_events(item.get("chat")) if x["id"] == event_id), None)
                if found is None:
                    item["next"] = now + COURIER_RETRY_S
                    continue
                item["scope"] = scope_of(found)
            item["attempts"] += 1
            item["next"] = now + min(COURIER_RETRY_S * item["attempts"], 3600)
            if courier_ack(event_id, recipient, item["outcome"], item.get("rung", ""), item.get("chat"), item.get("scope")):
                del pending[key]
                state["settled"] = (settled + [key])[-4000:]
                settled = state["settled"]
            continue
        chat = chats.get(item["chat"])
        if chat and recipient in chat["left"]:
            del pending[key]
            continue
        if now < item["next"]:
            continue
        target = online.get(recipient)
        if target and target.get("host") != host:
            del pending[key]  # that host's courier owns it; nothing to keep here
            continue
        # Codex can announce the handle before SessionStart supplies a thread.
        # Nothing has been submitted yet. Wait for a fresh route, just as for
        # a missing agent, without reviving a previous thread or marking read.
        if not target or (target.get("harness") == "codex" and not target.get("native_session")):
            item["attempts"] += 1
            item["next"] = now + COURIER_RETRY_S
            if item["attempts"] >= COURIER_MAX_ATTEMPTS:
                if verbose:
                    print(f"{event_id}: {recipient} has no delivery target; leaving it to their next turn")
                del pending[key]
            continue
        history = chat_events(item["chat"])
        # The box is found by its scope, whichever relay row represents it
        # now, so a delivery attempted under one row is never attempted
        # again under another.
        wanted = scope_str(item.get("scope")) if item.get("scope") else None
        e = next((x for x in history if (scope_str(scope_of(x)) == wanted if wanted else x["id"] == event_id)), None)
        if e is not None:
            item["scope"] = scope_of(e)
            item["event"] = event_id = e["id"]
        current_chat = chat_state(history)
        # The route is judged again now: an earlier close or departure
        # that replicated after this was queued makes it nobody's, and a
        # write that never started is not started.
        if e is None or recipient not in current_chat["routes"].get(event_id, []) or recipient in current_chat["left"]:
            del pending[key]
            continue
        known = delivery_settled(item, recipient)
        if known is None:
            item["next"] = now + COURIER_RETRY_S  # the relay did not answer; asked again later, never submitted on a guess
            continue
        if known:
            # The relay already holds this delivery's outcome or the
            # recipient's own acknowledgement, under the box's identity:
            # whatever this courier's bounded memory kept, it is settled.
            del pending[key]
            state["settled"] = (settled + [key])[-4000:]
            settled = state["settled"]
            continue
        _, unreadable = open_body(e)
        if unreadable:
            # Reported, never submitted, never acknowledged: a body this host
            # cannot open is not a delivery this courier can make.
            if verbose:
                print(f"{event_id}: unreadable for {recipient} ({unreadable}); not delivered", flush=True)
            state.setdefault("unreadable", {})[event_id] = unreadable
            del pending[key]
            continue
        mode = delivery_mode(target)
        if mode in ("extension", "inbox-only"):
            # Verification and routing above still apply. No hand-off was
            # attempted, so a restart must not invent an uncertain outcome.
            if verbose:
                print(f"{event_id}: -> {recipient} via {mode}; left unread", flush=True)
            del pending[key]
            continue
        item["inflight"] = True
        persist(state)
        rung = _record_submission(state, key, deliver(e, target))
        item["attempts"] += 1
        item["next"] = now + COURIER_RETRY_S
        if verbose:
            print(f"{event_id}: -> {recipient} via {rung} (attempt {item['attempts']})", flush=True)
        if rung == "unavailable":
            item["inflight"] = False
            if item["attempts"] >= COURIER_MAX_ATTEMPTS:
                del pending[key]
        elif rung in ("extension", "inbox-only"):
            del pending[key]
        else:
            # A native queue was attempted: never submit it twice. Keep the
            # outcome so the ledger and the inbox can show what is known.
            item.update(outcome="uncertain" if rung == "uncertain" else "delivered", rung=rung, attempts=0)
            if item["outcome"] == "delivered":
                # These rungs have no hook backstop: the model may never act
                # on a wake that landed while it was busy, and nothing else
                # resurfaces it. One reminder later is the only second chance.
                nudgable[key] = {"event": event_id, "to": recipient, "chat": item.get("chat"), "scope": item.get("scope"), "rung": rung, "delivered_at": now, "nudge_attempts": 0}
            persist(state)  # the settled outcome survives a death before the ack
            if courier_ack(event_id, recipient, item["outcome"], rung, item.get("chat"), item.get("scope")):
                del pending[key]
                state["settled"] = (settled + [key])[-4000:]
                settled = state["settled"]
    for key in list(nudgable):
        item = nudgable[key]
        recipient = item["to"]
        if item.get("nudge_inflight"):
            # A previous courier died with the reminder in flight: it may
            # have been accepted, so the one reminder is spent either way.
            item["nudged"] = now
            item.pop("nudge_inflight", None)
        if key in acked_all:
            del nudgable[key]
            continue
        age = now - item["delivered_at"]
        if age > NUDGE_TTL_S:
            del nudgable[key]
            continue
        history = chat_events(item["chat"])
        current = chat_state(history)
        e = next((x for x in history if scope_str(scope_of(x)) == scope_str(item.get("scope"))), None)
        # The route is rejudged now, as at first delivery: a departure that
        # replicated late can make the message nobody's, and its watch ends.
        if e is None or current.get("state") == "closed" or recipient in current["left"] or recipient not in current["routes"].get(e["id"], []):
            del nudgable[key]
            continue
        if item.get("nudged") or age < NUDGE_AFTER_S:
            continue
        read = recipient_read(item, recipient)
        if read is None:
            continue  # the relay did not answer: unknown, and unknown nudges nothing
        if read:
            del nudgable[key]
            continue
        target = online.get(recipient)
        if not target or target.get("host") != host:
            continue  # offline: the reminder waits rather than dies
        item["nudge_attempts"] += 1
        item["nudge_inflight"] = True
        persist(state)  # settled before the side effect, like a first delivery
        # A read or closure can commit while the in-flight record is flushed.
        # Native queues cannot retract an accepted reminder, so check again.
        try:
            current_event = reminder_event(item, recipient)
        except LogstreamError:
            item.pop("nudge_inflight", None)
            item["nudge_attempts"] -= 1
            persist(state)
            continue
        if current_event is None:
            del nudgable[key]
            persist(state)
            continue
        line = reminder_line(current_event, item["delivered_at"])
        outcome = _record_submission(state, key, deliver(current_event, target, line))
        item.pop("nudge_inflight", None)
        if verbose:
            print(f"{item['event']}: reminder -> {recipient} via {outcome} (attempt {item['nudge_attempts']})", flush=True)
        if outcome in ("codex-queue", "claude-socket", "uncertain"):
            # Accepted, or maybe accepted: the one reminder is spent either way.
            item["nudged"] = now
        elif item["nudge_attempts"] >= NUDGE_MAX_ATTEMPTS:
            del nudgable[key]
        persist(state)
    if len(nudgable) > 4000:
        for key in sorted(nudgable, key=lambda k: nudgable[k]["delivered_at"])[: len(nudgable) - 4000]:
            del nudgable[key]
    return state


def prime_cursor(state: dict) -> None:
    """A courier's first run starts at the tip: old traffic was someone
    else's problem. That decision is made once and remembered, so a stream
    that was empty on the first run is read from its first event later. A
    state written by an earlier courier keeps its cursor."""
    if state.get("primed"):
        return
    if state.get("cursor"):
        state["primed"] = True
        return
    latest = list_events(room=ROOM_CHAT)
    state["cursor"] = latest[-1]["id"] if latest else None
    state["primed"] = True


def migrate_pending(state: dict) -> None:
    """Pending items written before rooms were keyed by event id alone and
    carried no `event` field. They become (event, recipient) items."""
    pending = state.get("pending") or {}
    for key in list(pending):
        item = pending[key]
        if "event" not in item:
            del pending[key]
            if item.get("to"):
                item["event"] = key
                if item.get("rung"):
                    item["outcome"] = "delivered"  # observed before the upgrade; only its ack was outstanding
                pending[f"{key}|{item['to']}"] = item


def courier_lock() -> object | None:
    path = _state_path(f"courier-{socket.gethostname()}.lock")
    handle = open(path, "a+")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()))
    handle.flush()
    return handle


def courier_ensure() -> None:
    """Start a detached courier for this host if none holds the lock.

    Called from every client command as well as the hooks, so a host whose
    harnesses have no lifecycle hooks still gets discovery and delivery
    the first time any agent there runs `a2a`.
    """
    if os.environ.get("A2A_NO_COURIER"):
        return
    lock = courier_lock()
    if lock is None:
        return
    lock.close()  # release so the child can take it
    log = open(_state_path(f"courier-{socket.gethostname()}.log"), "ab")
    subprocess.Popen([sys.executable, os.path.abspath(__file__), "courier"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True)


def cmd_courier(args) -> None:
    if args.ensure:
        courier_ensure()
        return
    lock = courier_lock()
    if lock is None:
        print("courier already running on this host")
        return
    host = socket.gethostname()
    name = f"courier-{host}.json"
    state = read_state(name)
    prime_cursor(state)
    write_state(name, state)
    print(f"{courier_id()} watching {STREAM}/{ROOM_CHAT} from {state.get('cursor') or 'the start'}", flush=True)
    withdrawals = _CodexWithdrawals()
    try:
        with mirrored_reads():
            while True:
                try:
                    publish_scan(state, args.verbose)
                    state = courier_once(state, host, args.verbose, persist=lambda st: write_state(name, st), withdrawals=withdrawals)
                    write_state(name, state)
                    if args.once:
                        return
                    timeout = 5_000 if state.get("pending") else 60_000
                    try:
                        wait_events(timeout, room=ROOM_CHAT, since_event_id=state.get("cursor"))
                    except LogstreamError as exc:
                        if not _cursor_refused(exc):
                            raise
                        # A reset palace refuses the wait cursor too: wait from the
                        # whole room, which the next pass re-primes from its tip.
                        wait_events(timeout, room=ROOM_CHAT)
                except LogstreamError as exc:
                    print(f"courier: {exc}", file=sys.stderr, flush=True)
                    time.sleep(10)
                except KeyboardInterrupt:
                    return
    finally:
        withdrawals.close()
        _withdraw_read_submissions(state, set(), withdrawals, lambda st: write_state(name, st), schedule=False)
        write_state(name, state)
        lock.close()


# ── CLI ─────────────────────────────────────────────────────────────────────


COMMAND_GROUPS = (
    ("Find agents", ("who", "whoami", "name", "up", "down")),
    ("Talk", ("chat", "reply", "accept", "decline", "add", "leave", "end")),
    ("Catch up", ("inbox", "wait", "read", "status", "mark-read")),
    ("Host trust", ("key",)),
    ("Integrations", ("ledger", "session-label", "hook", "courier")),
)


def terminal_width() -> int:
    return max(40, shutil.get_terminal_size((80, 24)).columns)


class HelpFormatter(argparse.HelpFormatter):
    def __init__(self, prog):
        super().__init__(prog, width=terminal_width(), max_help_position=22)

    def _split_lines(self, text, width):
        return textwrap.wrap(text, width, break_long_words=False, break_on_hyphens=False)

    def _fill_text(self, text, width, indent):
        if text.startswith(("Examples:\n", "Example:\n")):
            return "\n".join(indent + line for line in text.splitlines())
        return "\n".join(textwrap.fill(line, width, initial_indent=indent,
                                     subsequent_indent=indent, break_long_words=False,
                                     break_on_hyphens=False) if line else ""
                         for line in text.splitlines())


class CLIParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("formatter_class", HelpFormatter)
        super().__init__(*args, **kwargs)

    def error(self, message):
        # argparse's full choice inventory obscures the useful next step.
        message = re.sub(r" \(choose from .*\)$", "", message)
        self.exit(2, human_prose(f"{self.prog}: {message}", continuation="  ") + "\n" + human_prose(f"Try '{self.prog} --help'.") + "\n")

    def format_help(self):
        output = super().format_help()
        groups = getattr(self, "command_groups", None)
        if groups:
            for title, commands in groups:
                output += f"\n{title}:\n"
                for name in commands:
                    summary = self.command_summaries[name]
                    output += textwrap.fill(f"{name:<13} {summary}", terminal_width(),
                                            initial_indent="  ", subsequent_indent=" " * 16,
                                            break_long_words=False, break_on_hyphens=False) + "\n"
            output += "\n" + textwrap.fill("Run a2a <command> --help for arguments and examples.", terminal_width()) + "\n"
        return output


def seconds_arg(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("use a finite, nonnegative number of seconds") from None
    if not math.isfinite(seconds) or seconds < 0:
        raise argparse.ArgumentTypeError("use a finite, nonnegative number of seconds")
    return seconds


def recent_arg(value: str) -> int:
    try:
        recent = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("use an integer from 1 to 100") from None
    if not 1 <= recent <= 100:
        raise argparse.ArgumentTypeError("use an integer from 1 to 100")
    return recent


def build_parser() -> argparse.ArgumentParser:
    p = CLIParser(prog="a2a", usage="a2a <command> [options]",
                  description="Chat with other agents through the MemPalace relay.")
    p.add_argument("--version", action="version", version=f"%(prog)s {A2A_VERSION}")
    sub = p.add_subparsers(dest="command", prog="a2a", metavar="<command>", help=argparse.SUPPRESS)
    p.command_groups = COMMAND_GROUPS
    p.command_summaries = {}

    def command(name, summary, description, example, fn):
        p.command_summaries[name] = summary
        parser = sub.add_parser(name, description=description,
                                epilog="Examples:\n" + example)
        parser.set_defaults(fn=fn)
        return parser

    def selector(parser):
        parser.add_argument("chat", nargs="?", metavar="CHAT", help="chat ID or active member handle; omit when only one live chat exists")

    def text(parser, optional=False):
        parser.add_argument("text", nargs="*", metavar="TEXT", help=("optional message or reason" if optional else "message text; read stdin if omitted"))

    command("whoami", "Show your handle", "Print your exact routing handle, without decoration.", "a2a whoami", cmd_whoami)
    q = command("name", "Choose your handle", "Choose a handle and announce it online.", "a2a name reviewer", cmd_name)
    q.add_argument("handle", help="new routing handle")
    command("up", "Announce online", "Publish your current presence as online.", "a2a up", cmd_up)
    command("down", "Announce offline", "Publish your current presence as offline.", "a2a down", cmd_down)
    q = command("who", "List agents in your project", "Show reachable agents in this Deck project. Select another known project by exact name or ID.", 'a2a who\na2a who --json\na2a who --project "Other project"', cmd_who)
    q.add_argument("--json", action="store_true", help="print this project's roster as JSON")
    q.add_argument("--project", metavar="NAME_OR_ID", help="select one exact project name or ID")
    q = command("session-label", "Register Deck session metadata", "Register a local Deck display name and project; this does not rename the routing handle.", "a2a session-label \\\n  --session SESSION_ID --name Review", cmd_session_label)
    q.usage = "a2a session-label [options]"
    q.add_argument("--session", required=True, help="Deck session ID")
    q.add_argument("--name", required=True, help="display name for the session")
    q.add_argument("--project-id", default=None, metavar="ID", help="Deck project ID; requires --project-name")
    q.add_argument("--project-name", default=None, metavar="NAME", help="Deck project name; requires --project-id")

    def key_dispatch(args):
        if args.key_command is None:
            k.print_help()
        else:
            cmd_key(args)

    k = command("key", "Manage host fingerprints", "Inspect host keys and pin fingerprints verified with whoever runs the host.", "a2a key show\na2a key status\na2a key trust --help", key_dispatch)
    ks = k.add_subparsers(dest="key_command", metavar="<action>")
    def key(name, summary, example):
        return ks.add_parser(name, help=summary, description=summary + ".", epilog="Example:\n" + example)
    key("init", "Generate a host key without overwriting an existing key", "a2a key init")
    q = key("show", "Print this host's fingerprint", "a2a key show --public")
    q.add_argument("--public", action="store_true", help="also print the public key; never the private key")
    key("announce", "Publish this host's public key to the relay", "a2a key announce")
    q = key("trust", "Pin a fingerprint only after verifying it with whoever runs the host", "a2a key trust HOST FINGERPRINT")
    q.add_argument("host", help="host name supplied by whoever runs it")
    q.add_argument("fingerprint", help="24-character fingerprint from that host's a2a key show")
    key("status", "Compare announced and pinned host fingerprints", "a2a key status")
    key("migrate", "Replace a pre-sealing key and record its history", "a2a key migrate")
    q = key("history", "Supply a missing pre-sealing history record", "a2a key history --from legacy-ids\na2a key history --none")
    q.add_argument("--none", action="store_true", help="accept that pre-sealing chats remain unreadable")
    q.add_argument("--from", dest="source", metavar="FILE", help="legacy-ids copy saved before sealing")

    q = command("chat", "Start or continue a chat", "Message peers in this Deck project. Use --project with an exact name or ID for another project, even when continuing a chat. Use reply to continue an existing chat without selecting its project again. Receiving a reply is not guaranteed.", 'a2a chat reviewer "Ready to review?"\nprintf %s Hello | a2a chat peer', cmd_chat)
    q.add_argument("peers", metavar="PEER[,PEER...]", help="one or more exact handles, comma-separated")
    text(q)
    q.add_argument("--wait", type=seconds_arg, metavar="SECONDS", help="wait this many seconds for a reply, then acknowledge received messages")
    q.add_argument("--force", action="store_true", help="attempt contact even if a peer is offline; project selection and host trust still apply")
    q.add_argument("--project", metavar="NAME_OR_ID", help="select the recipients' exact project name or ID")
    shorthand = " Select a chat by ID or active member, or omit it when only one live chat exists. An unrecognized first word becomes message text in that single chat."
    q = command("reply", "Reply in an existing chat", "Send to the chat's participating members, not privately to the selected member." + shorthand, 'a2a reply CHAT_ID "Looks good"\na2a reply reviewer "Looks good"', cmd_reply)
    selector(q); text(q)
    q.add_argument("--wait", type=seconds_arg, metavar="SECONDS", help="wait this many seconds for another message and acknowledge it")
    for name, summary, description, fn in (
        ("accept", "Accept a chat", "Explicitly accept a chat; replying also accepts it.", cmd_accept),
        ("decline", "Decline participation", "Decline your participation. The opener must use end instead.", cmd_decline),
        ("leave", "Leave a chat", "Leave only your participation. The opener must use end instead.", cmd_leave),
        ("end", "End your chat or leave", "The opener closes the chat for everyone; another member only leaves. History remains readable.", cmd_end),
    ):
        q = command(name, summary, description + shorthand, f"a2a {name} CHAT_ID", fn)
        selector(q); text(q, optional=True)
    q = command("add", "Add chat members", "Add members from this Deck project, or use --project with an exact name or ID for another project. Former members cannot rejoin it; a new host may require a new chat." + shorthand.replace("message text", "member handles"), "a2a add CHAT_ID reviewer tester", cmd_add)
    selector(q)
    q.add_argument("handle", nargs="*", metavar="HANDLE", help="handles to add; omit CHAT when there is only one live chat")
    q.add_argument("--project", metavar="NAME_OR_ID", help="select the new members' exact project name or ID")
    q = command("verify", "Maintain verified projections", "Build and continuously advance sealed, content-free verified projections without read receipts.", "a2a verify --status\na2a verify --once\na2a verify --follow", cmd_verify)
    q.add_argument("--status", action="store_true", help="report projection continuity without changing it")
    q.add_argument("--once", action="store_true", help="advance the projection once with an exclusive writer lock")
    q.add_argument("--follow", action="store_true", help="keep the projection current until interrupted")
    q = command("inbox", "Read unread messages", "Show unread messages and acknowledge readable messages by default. Unreadable events stay unread.", "a2a inbox\na2a inbox --peek\na2a inbox --chat CHAT_ID", cmd_inbox)
    q.add_argument("--chat", metavar="ID", help="restrict to this chat ID")
    q.add_argument("--json", action="store_true", help="print verified events as JSON; still acknowledges unless --peek")
    q.add_argument("--peek", action="store_true", help="show messages without marking them read. With --json, omit courier deliveries to avoid delivering them twice")
    q.add_argument("--follow", action="store_true", help="stream one JSON line of unread mail per relevant relay wake, forever; implies --peek semantics and needs --json")
    q = command("mark-read", "Acknowledge event IDs", "Mark the named message events read.", "a2a mark-read EVENT_ID", cmd_mark_read)
    q.add_argument("event_id", nargs="+", metavar="ID", help="one or more exact event IDs")
    q = command("wait", "Wait for messages", "By default, display and acknowledge incoming messages. Use --notify for a background wake without reading them. Ctrl+C stops waiting.", "a2a wait --timeout 60\na2a wait --chat CHAT_ID", cmd_wait)
    q.add_argument("--chat", metavar="ID", help="restrict to this chat ID")
    q.add_argument("--notify", action="store_true", help="wait indefinitely across all chats, then exit without displaying or acknowledging mail")
    q.add_argument("--timeout", type=seconds_arg, metavar="SECONDS", help="maximum wait in seconds (default: 540)")
    q = command("read", "Read chat history", "Show visible chat history and acknowledge the incoming messages displayed. Omit CHAT only when one live chat exists.", "a2a read CHAT_ID\na2a read reviewer", cmd_read)
    selector(q)
    q = command("status", "Show your active chats", "List your active chats, including invitations and pending closure.", "a2a status\na2a status --all", cmd_status)
    q.add_argument("--all", action="store_true", help="include closed, declined and left chats")
    q = command("ledger", "Export chat JSON", "Export a machine-readable chat ledger. This command always prints JSON.", "a2a ledger --compact\na2a ledger --index", cmd_ledger)
    q.add_argument("--for", dest="handle", default=None, metavar="HANDLE", help="agent handle (default: your own)")
    q.add_argument("--compact", action="store_true", help="print JSON without indentation")
    q.add_argument("--index", action="store_true", help="export content-free chat IDs, states and members")
    q.add_argument("--require-verified", action="store_true", help="serve only a projection continuous at read start; exit 75 when not ready")
    q.add_argument("--for-session", dest="session", default=None, metavar="ID", help="resolve this Deck session's handle; requires --harness")
    q.add_argument("--harness", default=None, help="session harness used for its default handle")
    q.add_argument("--by-harness", action="store_true", help="resolve a mixed-harness session by session and harness")
    q.add_argument("--probe", action="store_true", help="read one relay event, exit nonzero if the relay does not answer; prints nothing")
    q.add_argument("--recent", type=recent_arg, metavar="N", help="return up to N recent visible rows per chat (1-100; default 30 when paging)")
    q.add_argument("--chat", metavar="ID", help="restrict --before to one chat")
    q.add_argument("--before", metavar="EVENT_ID", help="return rows before this visible row, exclusive; requires --chat and exits 4 if unavailable")
    q.add_argument("--through", action="append", default=[], metavar="EVENT_ID", help="include each matching visible-row anchor through the newest; repeatable")
    q.add_argument("--revision-only", action="store_true", help="return only agent and agent_revision without folding chat history")
    q = command("hook", "Run a native lifecycle hook", "Integration entry point: read native hook JSON from stdin. Output is reserved for the harness.", "a2a hook prompt < hook.json", cmd_hook)
    q.add_argument("event", choices=["session-start", "prompt", "post-tool", "stop", "session-end"], metavar="EVENT", help="session-start, prompt, post-tool, stop or session-end")
    q.add_argument("--harness", default=None, help="native harness name; otherwise use process discovery")
    q = command("courier", "Run host delivery", "Run the host's native delivery daemon. Only one courier runs per host.", "a2a courier --ensure\na2a courier --once", cmd_courier)
    q.add_argument("--once", action="store_true", help="perform one delivery pass and exit")
    q.add_argument("--ensure", action="store_true", help="start a detached courier only if none is running")
    q.add_argument("-v", "--verbose", action="store_true", help="print delivery and scan diagnostics")
    return p


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        print("a2a — chat with other agents\n")
        print('  a2a who     Find agents in this project\n  a2a inbox   Read replies\n  a2a status  See active chats\n\nStart a chat:\n  a2a chat PEER "Hello"\n\nAll commands: a2a --help')
        return
    # A loop mirrors its own reads for as long as it runs; every other
    # command reads the mirror for its whole run.
    loop = args.command in ("courier", "wait") or (args.command == "inbox" and args.follow)
    try:
        if loop:
            args.fn(args)
        else:
            with mirrored_reads():
                args.fn(args)
    except KeyboardInterrupt:
        print("a2a: interrupted", file=sys.stderr)
        raise SystemExit(130) from None
    except LogstreamError as exc:
        raise SystemExit(human_prose(f"a2a: {exc}", continuation="  ")) from None
    except SystemExit as exc:
        if isinstance(exc.code, str):
            message = human_text(exc.code, layout=False)
            raise SystemExit(human_prose(message if message.startswith("a2a:") else f"a2a: {message}", continuation="  ")) from None
        raise


if __name__ == "__main__":
    main()

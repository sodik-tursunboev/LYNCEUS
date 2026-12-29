"""Keep up with a mailbox: new mail is analysed once, missed mail is found again (M5, ADR-017).

The loop is "connect, look back a few days, then follow the history". Everything that can go wrong
has a stated outcome: an expired history position (HTTP 404) triggers a bounded re-list, a message
deleted before it was fetched is counted as vanished, a failed analysis is retried a few times and
then recorded, and Gmail being unreachable or throttling us only delays the next poll. Nothing is
ever turned into "no phishing found". Message ids are kept as SHA-256 hashes; the raw message
lives in memory for one analysis.
"""

import hashlib
import json
import logging
import os
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from core.contracts import VerdictState
from core.email.engine import EmailAnalysis, EmailReport, unscored
from core.mailbox.gmail import GmailError, HistoryPage, ListPage

log = logging.getLogger(__name__)
SEEN_LIMIT = 5000
MAX_ATTEMPTS = 3
MAX_PER_POLL = 200  # a burst is queued for the next poll, not dropped
MAX_FAILURES = 5  # messages failing in one poll with none getting through: it is not the messages
_WHOLE_MAILBOX = frozenset({"auth", "rate", "network"})  # never the fault of one message


class MailSource(Protocol):
    """What the sync needs from a mailbox, whoever provides it (Gmail, Microsoft Graph)."""

    def profile_history_id(self) -> str: ...

    def list_recent(self, days: int, page: str | None = None) -> ListPage: ...

    def history(self, start_history_id: str, page: str | None = None) -> HistoryPage: ...

    def get_raw(self, message_id: str) -> bytes: ...


def message_key(message_id: str) -> str:
    return hashlib.sha256(message_id.encode()).hexdigest()


def unfinished(report: EmailReport) -> str | None:
    """Why a message was not examined to the end, as a reason code, or None. A sender can bring any
    of these about (nesting, size, padding, a file that breaks its parser), so none is left out.
    Attachments past the per-message count and formats nothing here opens are the report's own
    words, not a failure."""
    if report.reason is not None:
        return None if report.reason == "empty" else report.reason
    if report.summary is not None and report.summary.limits_hit:
        return "scan_limits"
    for f in report.files:
        if f.status not in ("ok", "skipped", "unsupported"):
            return f"attachment_{f.status}"
    return "error" if report.verdict.state is VerdictState.ERROR else None


@dataclass
class Stats:
    analysed: int = 0
    vanished: int = 0
    too_large: int = 0
    gave_up: int = 0
    unfinished: int = 0  # stored UNKNOWN or ERROR because the parser could not finish (H1 A6)
    recoveries: int = 0
    backlog: bool = False  # the last poll stopped at its limit with mail still to read
    polls: int = 0
    last_poll: float | None = None
    last_error: str | None = None
    flagged: list[dict[str, object]] = field(
        default_factory=list
    )  # newest last, no addresses or subjects


class State:
    """What survives a restart: the history position, analysed ids (as hashes), retries."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.look_only = False  # read the position, write nothing: this mail stays new to the core
        self.history_id: str | None = None
        self.seen: deque[str] = deque(maxlen=SEEN_LIMIT)
        self.attempts: dict[str, int] = {}
        self._seen_set: set[str] = set()
        self._written = path.exists()
        self._signed_out = False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            hid = data.get("history_id")
            self.history_id = (
                hid if isinstance(hid, str) and 0 < len(hid) <= 4096 and hid.isprintable() else None
            )
            for k in data.get("seen", []):
                if isinstance(k, str) and len(k) == 64:
                    self._remember(k)
            self.attempts = {
                k: int(v) for k, v in data.get("attempts", {}).items() if isinstance(v, int)
            }
        except (OSError, ValueError, TypeError, AttributeError):
            pass  # no file yet, or damaged: start "not connected"; the look-back covers the gap

    def _remember(self, key: str) -> None:
        if key in self._seen_set:
            return
        if len(self.seen) == SEEN_LIMIT:
            self._seen_set.discard(self.seen[0])
        self.seen.append(key)
        self._seen_set.add(key)

    def has(self, key: str) -> bool:
        return key in self._seen_set

    def mark(self, key: str) -> None:
        self._remember(key)
        self.attempts.pop(key, None)

    def begin(self) -> None:
        """Before a poll: `disconnect` (another process) removes the file, and this position goes
        with it. It belongs to an account that is signed out and must not serve the next one."""
        if self._signed_out or (self._written and not self.path.exists()):
            self._signed_out = self._written = False
            self.history_id = None
            self.seen.clear()
            self._seen_set.clear()
            self.attempts.clear()

    def save(self) -> None:
        if self._written and not self.path.exists():
            self._signed_out = True  # in the middle of a poll: nothing more of it is written
        if self.look_only or self._signed_out:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        body = {"history_id": self.history_id, "seen": list(self.seen), "attempts": self.attempts}
        tmp.write_text(json.dumps(body), encoding="utf-8")
        replace_retrying(tmp, self.path)
        self._written = True


def replace_retrying(src: Path, dst: Path, tries: int = 6) -> None:
    """os.replace, retried briefly: on Windows a virus scanner or the indexer can hold the target
    for a moment right after it was written, and the rename then fails with "Access is denied".
    Seen in the test suite (2 of 4 runs of a burst of saves); the poller's own state was at risk
    too.
    The last failure is raised: a state that cannot be saved is not silently dropped."""
    for attempt in range(tries):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == tries - 1:
                raise
            time.sleep(0.02 * (2**attempt))  # 20 ms, 40 ms, ... about 0.6 s in all


class Mailbox:
    def __init__(
        self,
        client: MailSource,
        analyze: Callable[[bytes], EmailAnalysis],
        store: Callable[[EmailAnalysis], None],
        state: State,
        lookback_days: int = 2,
        fetch_gap: float = 0.7,  # a raw fetch costs 60 of 6,000 units a minute
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
        on_malicious: Callable[[str, uuid.UUID], None] | None = None,
    ) -> None:
        self.client, self.analyze, self.store, self.state = client, analyze, store, state
        self.on_malicious = on_malicious  # M6b: proposes (never performs) a quarantine
        self.lookback_days, self.fetch_gap, self._sleep, self._clock = (
            lookback_days, fetch_gap, sleep, clock,
        )  # fmt: skip
        self.stats = Stats()
        self.backoff_until = 0.0
        self._deferred = (
            False  # a message must be tried again, so the history position must not move on
        )
        self._truncated = False  # the per-poll limit left unread mail: same rule, position stays
        self._stuck: set[str] = set()  # failed in an earlier poll: tried after all other mail
        self._late: dict[str, str] = {}  # those of them met in this poll, by key
        self._failed: dict[str, Exception] = {}  # what failed in this poll, by key
        self._through = 0  # messages finished in this poll
        self._restored: deque[str] = deque()  # ids to leave alone; filled from another thread

    def leave_alone(self, message_id: str) -> None:
        """A message you had moved back to the inbox: judged once, and decided by you."""
        self._restored.append(message_key(message_id))

    def poll(self) -> None:
        """One round. Never raises for a Gmail problem: it records it and waits."""
        if self._clock() < self.backoff_until:
            return
        self.stats.polls += 1
        self._late, self._failed, self._through = {}, {}, 0
        self.state.begin()
        while self._restored:
            self.state.mark(self._restored.popleft())
        try:
            if self.state.history_id is None:
                self._connect()
            else:
                self._follow()
            self._settle()
            self.stats.last_error = None
        except GmailError as e:
            self.stats.last_error = e.kind
            wait = (
                e.retry_after if e.retry_after is not None else 60.0 if e.kind != "auth" else 300.0
            )
            self.backoff_until = self._clock() + min(wait, 900.0)
            log.warning("mailbox poll stopped: %s", e.kind)
        except Exception:
            self.stats.last_error = "internal"  # e.g. nothing can be stored: not "connected"
            raise
        self.stats.last_poll = self._clock()

    # ---- the three situations -------------------------------------------------------------

    def _connect(self) -> None:
        """First time, or after losing the position: note where "now" is, then read recent days."""
        start = (
            self.client.profile_history_id()
        )  # before listing, so mail arriving meanwhile is not missed
        self._deferred = False
        self._truncated = False
        self.stats.backlog = False
        self._relist()
        if self._deferred:
            return  # stay "not connected": the next poll lists again and skips what is done
        self.state.history_id = start
        self.state.save()

    def _follow(self) -> None:
        if self.state.history_id is None:
            return self._connect()
        page: str | None = None
        done = 0
        self._deferred = False
        self._truncated = False
        self.stats.backlog = False
        while True:
            try:
                h = self.client.history(self.state.history_id, page)
            except GmailError as e:
                if e.kind != "history_gone":
                    raise
                self.stats.recoveries += 1
                log.warning(
                    "the saved history position expired; reading the last %d days",
                    self.lookback_days,
                )
                self.state.history_id = None
                self._connect()
                return
            done += self._process(h.ids, MAX_PER_POLL - done)
            if self._truncated:
                # unread mail is left on this very page: moving the position now would lose it
                self.stats.backlog = True
                return
            if h.next_page and done < MAX_PER_POLL:
                page = h.next_page
                continue
            if h.next_page:
                self.stats.backlog = True
                return  # keep the old position; the rest is read next poll (seen ids are skipped)
            if self._deferred:
                self._deferred = False
                return  # a message is waiting for a retry: read this range again next time
            self.state.history_id = h.history_id
            self.state.save()
            return

    def _relist(self) -> None:
        if self.lookback_days <= 0:
            return
        page: str | None = None
        done = 0
        while True:
            listing = self.client.list_recent(self.lookback_days, page)
            done += self._process(listing.ids, MAX_PER_POLL - done)
            if self._truncated or (listing.next_page and done >= MAX_PER_POLL):
                # mail is left over: do not call this connected yet; the next poll lists again
                # and skips what is already done
                self._deferred = True
                self.stats.backlog = True
                return
            if not listing.next_page:
                return
            page = listing.next_page

    # ---- one message -----------------------------------------------------------------------

    def _process(self, ids: list[str], budget: int) -> int:
        taken = 0
        for mid in ids:
            key = message_key(mid)
            if self.state.has(key):
                continue
            if key in self._stuck:
                self._late[key] = mid
                self._deferred = True  # still unread: the position stays
                continue
            if taken >= budget:
                self._truncated = True  # an unread message is left behind
                break
            taken += 1
            self._try(mid, key)
            self._sleep(self.fetch_gap)
        return taken

    def _try(self, mid: str, key: str) -> None:
        """One message, whose own trouble is put aside: a message the provider cannot deliver, or
        that we cannot store, must not stop the mail behind it. What concerns the whole mailbox
        (signed out, throttled, offline) still ends the poll, and so do several failures in a row
        with nothing getting through."""
        try:
            self._one(mid, key)
        except Exception as e:
            if isinstance(e, GmailError) and e.kind in _WHOLE_MAILBOX:
                raise
            self._deferred = True
            self._stuck.add(key)
            self._failed[key] = e
            if not self._through and len(self._failed) >= MAX_FAILURES:
                raise
        else:
            self._stuck.discard(key)

    def _settle(self) -> None:
        """After all other mail: the messages that failed before, once more. One that fails while
        others get through is itself at fault; after MAX_ATTEMPTS such polls it is recorded as not
        analysed, so the position can move on. Otherwise the failure is reported and waits."""
        for key, mid in list(self._late.items())[:MAX_PER_POLL]:
            self._try(mid, key)
            self._sleep(self.fetch_gap)
        for key, trouble in list(self._failed.items()) if self._through else []:
            n = self.state.attempts.get(key, 0) + 1
            self.state.attempts[key] = n
            if n >= MAX_ATTEMPTS:
                log.warning("a message could not be read or stored: %s", type(trouble).__name__)
                self.stats.gave_up += 1
                self.store(
                    unscored(
                        uuid.uuid4(), key, VerdictState.ERROR,
                        "The message could not be read or recorded.", "unreadable",
                    )
                )  # fmt: skip
                self.state.mark(key)
                self._stuck.discard(key)
                del self._failed[key]
                self._not_analysed("unreadable")
            self.state.save()
        for trouble in self._failed.values():
            raise trouble

    def _not_analysed(self, reason: str) -> None:
        """A message the parser could not finish is never silent (H1 A6): it joins the flagged list
        as NOT_ANALYSED with its reason code, so the agent and the console say so. Not safe."""
        self.stats.unfinished += 1
        self.stats.flagged.append(
            {"at": self._clock(), "state": "NOT_ANALYSED", "score": None, "rules": [reason]}
        )
        del self.stats.flagged[:-50]

    def _one(self, mid: str, key: str) -> None:
        try:
            raw = self.client.get_raw(mid)
        except GmailError as e:
            if e.kind == "not_found":  # deleted or moved before we got to it
                self.stats.vanished += 1
                self.state.mark(key)
                self.state.save()
                self._through += 1
                return
            if e.kind == "too_large":
                self.stats.too_large += 1
                analysis = unscored(
                    uuid.uuid4(), key, VerdictState.UNKNOWN,
                    "The message is over the size limit and was not opened.", "too_large",
                )  # fmt: skip
                self.store(analysis)
                self.state.mark(key)
                self.state.save()
                self._through += 1
                self._not_analysed("too_large")
                return
            raise
        analysis = self.analyze(raw)
        verdict = analysis.report.verdict
        if verdict.state is VerdictState.ERROR:
            n = self.state.attempts.get(key, 0) + 1
            if n < MAX_ATTEMPTS:
                self.state.attempts[key] = n
                self.state.save()
                self._deferred = True
                return
            self.stats.gave_up += 1
        self.store(analysis)
        self.state.mark(key)
        self.state.save()
        self._through += 1
        self.stats.analysed += 1
        if verdict.state in (VerdictState.ERROR, VerdictState.UNKNOWN) and (
            reason := unfinished(analysis.report)
        ):
            self._not_analysed(reason)
        if verdict.state in (VerdictState.MALICIOUS, VerdictState.SUSPICIOUS):
            self.stats.flagged.append(
                {
                    "at": self._clock(),
                    "state": verdict.state.value,
                    "score": verdict.risk_score,
                    "rules": [s.rule_id for s in verdict.signals][:5],
                }
            )
            del self.stats.flagged[:-50]
        if verdict.state is VerdictState.MALICIOUS and self.on_malicious is not None:
            try:
                self.on_malicious(mid, verdict.id)
            except Exception as e:  # noqa: BLE001  (a proposal must never stop the poll)
                # only the class is logged: a database error can carry the statement's parameters,
                # and the message id must never reach a log
                log.warning("proposing a quarantine failed: %s", type(e).__name__)

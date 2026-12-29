"""One message that fails on its own (the provider cannot deliver it, or it cannot be stored) must
not stop the mail behind it, must not be lost without a word, and must not be confused with a
provider that is down. Against the fake Gmail and the fake Graph."""

from pathlib import Path
from typing import Any

import httpx
import pytest
from gmailhelp import FakeGmail
from graphhelp import FakeGraph
from mailhelp import analyze, eml

from core.contracts import VerdictState
from core.email.engine import EmailAnalysis
from core.mailbox.gmail import GmailClient, make_client
from core.mailbox.graph import GraphClient
from core.mailbox.sync import MAX_ATTEMPTS, Mailbox, State


def mail(n: int) -> bytes:
    return eml(subject=f"Lunch {n}", text=f"see you at noon {n}")


class Rig:
    """A mailbox whose raw fetch fails for the ids in `broken` (every time, like a message Graph
    cannot convert), over either fake."""

    def __init__(self, tmp: Path, provider: str, page_size: int = 100) -> None:
        self.fake: Any = FakeGmail(page_size) if provider == "gmail" else FakeGraph(page_size)
        self.broken: dict[str, int] = {}  # id -> HTTP status
        self.fetches: list[str] = []
        self.stored: list[EmailAnalysis] = []
        self.unstorable: set[bytes] = set()
        self.now = 1_000_000.0
        self.tmp = tmp
        client = GmailClient if provider == "gmail" else GraphClient
        self.client: Any = client(lambda: "t", make_client(httpx.MockTransport(self._handle)))
        self.box = self.make()

    def make(self) -> Mailbox:
        return Mailbox(
            self.client, analyze, self._store, State(self.tmp / "state.json"), 2,
            fetch_gap=0, sleep=lambda _s: None, clock=lambda: self.now,
        )  # fmt: skip

    def _store(self, a: EmailAnalysis) -> None:
        if a.input_sha256.encode() in self.unstorable:
            raise ValueError("this row cannot be written")
        self.stored.append(a)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "/messages/" in path and "/delta" not in path:
            mid = path.split("/messages/")[1].removesuffix("/$value")
            self.fetches.append(mid)
            if mid in self.broken:
                return httpx.Response(self.broken[mid], json={"error": {"code": "x"}})
        return self.fake._handle(request)  # noqa: SLF001

    def poll(self, times: int = 1) -> None:
        for _ in range(times):
            self.now += 1000  # any wait after an error is over
            self.box.poll()

    @property
    def analysed(self) -> int:
        return sum(a.report.reason is None for a in self.stored)


@pytest.fixture(params=["gmail", "outlook"])
def rig(request: pytest.FixtureRequest, tmp_path: Path) -> Rig:
    return Rig(tmp_path, request.param)


@pytest.mark.parametrize("status", [500, 403, 400])
def test_a_message_the_provider_cannot_deliver_does_not_stop_the_mail_behind_it(
    rig: Rig, status: int
) -> None:
    rig.poll()
    rig.fake.add("poison", mail(0))
    rig.broken["poison"] = status
    rig.fake.add("after", mail(1))
    rig.poll(2)
    assert rig.analysed == 1
    for n in range(2, 8):
        rig.fake.add(f"later{n}", mail(n))
        rig.poll()
    assert rig.analysed == 7  # everything behind it was read, once


def test_it_is_retried_and_then_recorded_as_not_analysed_never_as_safe(rig: Rig) -> None:
    rig.poll()
    rig.fake.add("poison", mail(0))
    rig.broken["poison"] = 500
    for n in range(1, MAX_ATTEMPTS + 3):
        rig.fake.add(f"m{n}", mail(n))
        rig.poll()
    given_up = [a for a in rig.stored if a.report.reason is not None]
    assert [(a.report.verdict.state, a.report.reason) for a in given_up] == [
        (VerdictState.ERROR, "unreadable")
    ]
    assert rig.box.stats.gave_up == 1 and rig.box.stats.last_error is None
    assert [(f["state"], f["rules"]) for f in rig.box.stats.flagged] == [
        ("NOT_ANALYSED", ["unreadable"])
    ]
    asked = rig.fetches.count("poison")
    rig.poll(3)
    assert rig.fetches.count("poison") == asked  # and it is over


def test_a_message_that_fails_for_a_while_is_analysed_when_it_comes_back(rig: Rig) -> None:
    rig.poll()
    rig.fake.add("slow", mail(0))
    rig.broken["slow"] = 503
    rig.poll(10)  # nothing else arrives: nothing says that it is the message and not the provider
    assert rig.stored == [] and rig.box.stats.last_error == "server"
    del rig.broken["slow"]
    rig.poll()
    assert rig.analysed == 1 and rig.box.stats.last_error is None


def test_a_provider_that_delivers_nothing_costs_no_message_its_analysis(rig: Rig) -> None:
    rig.poll()
    for n in range(20):
        rig.fake.add(f"m{n}", mail(n))
        rig.broken[f"m{n}"] = 500
    before = len(rig.fetches)
    rig.poll()
    assert len(rig.fetches) - before <= 5  # and it is not hammered with the whole backlog
    rig.poll(20)
    assert rig.stored == [] and rig.box.stats.last_error == "server"
    rig.broken.clear()
    rig.poll(3)
    assert rig.analysed == 20 and rig.box.stats.gave_up == 0


def test_poison_at_the_front_does_not_hide_a_second_page(rig: Rig) -> None:
    rig.fake.page_size = 10
    rig.poll()
    for n in range(10):  # the whole first page
        rig.fake.add(f"poison{n}", mail(100 + n))
        rig.broken[f"poison{n}"] = 500
    for n in range(12):
        rig.fake.add(f"m{n}", mail(n))
    rig.poll(4)
    assert rig.analysed == 12


@pytest.mark.parametrize("status", [401, 429])
def test_a_refusal_that_concerns_the_whole_mailbox_still_stops_the_poll(
    rig: Rig, status: int
) -> None:
    rig.poll()
    for n in range(3):
        rig.fake.add(f"m{n}", mail(n))
        rig.broken[f"m{n}"] = status
    before = len(rig.fetches)
    rig.poll()
    assert len(rig.fetches) - before == 1


def test_a_message_that_cannot_be_stored_does_not_stop_the_mail_behind_it(rig: Rig) -> None:
    rig.poll()
    rig.unstorable.add(analyze(mail(0)).input_sha256.encode())
    rig.fake.add("odd", mail(0))
    rig.fake.add("m1", mail(1))
    with pytest.raises(ValueError, match="cannot be written"):  # said, as before
        rig.poll()
    assert rig.analysed == 1
    for n in range(2, 8):
        rig.fake.add(f"m{n}", mail(n))
        try:
            rig.poll()
        except ValueError:
            continue
    assert rig.analysed == 7
    assert [a.report.reason for a in rig.stored if a.report.reason] == ["unreadable"]


def test_the_count_survives_a_restart(rig: Rig) -> None:
    rig.poll()
    rig.fake.add("poison", mail(0))
    rig.broken["poison"] = 500
    for n in range(1, 9):
        rig.fake.add(f"m{n}", mail(n))
        rig.poll()
        rig.box = rig.make()  # the process starts again
    rig.poll()
    assert rig.analysed == 8
    assert rig.box.stats.gave_up <= 1


def test_a_mailbox_whose_verdicts_cannot_be_stored_does_not_look_healthy(rig: Rig) -> None:
    from core.mailbox.service import MailboxService

    rig.poll()
    rig.unstorable.add(analyze(mail(0)).input_sha256.encode())
    rig.fake.add("m0", mail(0))
    token: Any = type("Token", (), {"load": staticmethod(lambda: "r")})()
    service = MailboxService(rig.box, token, None, 1.0)
    assert service.status()["state"] == "connected"
    with pytest.raises(ValueError, match="cannot be written"):
        rig.poll()
    assert service.status()["state"] == "error"  # it was "connected": all in order
    rig.unstorable.clear()
    rig.poll()
    assert service.status()["state"] == "connected" and rig.analysed == 1

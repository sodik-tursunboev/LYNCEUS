"""Signing in and out while the core runs: the old account's place in the mailbox goes with it, the
sign-in page says only what is known, and an unexpected failure is logged by its class alone."""

import logging
import socket
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from gmailhelp import FakeGmail
from mailhelp import analyze, eml
from sqlalchemy import create_engine

from core.db import models as db
from core.email.engine import EmailAnalysis
from core.mailbox import oauth
from core.mailbox.gmail import GmailClient, make_client
from core.mailbox.quarantine import MailQuarantineRunner
from core.mailbox.service import MailboxService
from core.mailbox.sync import Mailbox, State
from core.mailbox.tokens import TokenFile


class Desk:
    def __init__(self, tmp: Path) -> None:
        self.fake = FakeGmail()
        self.path = tmp / "gmail-state.json"
        self.stored: list[EmailAnalysis] = []
        self.meanwhile: Callable[[], None] | None = None
        self.box = self.make()

    def make(self) -> Mailbox:
        def handle(request: httpx.Request) -> httpx.Response:
            return self.fake._handle(request)  # noqa: SLF001

        return Mailbox(
            GmailClient(lambda: "t", make_client(httpx.MockTransport(handle))), analyze,
            self.store, State(self.path), 2, fetch_gap=0, sleep=lambda _s: None,
        )  # fmt: skip

    def store(self, a: EmailAnalysis) -> None:
        self.stored.append(a)
        if self.meanwhile:
            self.meanwhile()

    def other_account(self) -> None:
        """`disconnect`, then `connect` as someone else, in another process."""
        self.path.unlink()
        self.fake = FakeGmail()
        self.fake.current = 5000  # that mailbox is further along than the old position
        self.fake.add("theirs", eml(subject="already in the inbox"))


def test_another_account_starts_at_its_own_beginning(tmp_path: Path) -> None:
    desk = Desk(tmp_path)
    desk.fake.add("mine", eml())
    desk.box.poll()
    assert desk.box.state.history_id is not None and len(desk.stored) == 1
    desk.other_account()
    desk.box.poll()
    assert len(desk.stored) == 2  # read by the look-back, as after any first connection
    assert State(desk.path).history_id == desk.box.state.history_id
    assert len(desk.box.state.seen) == 1  # nothing of the old account is written again


def test_a_poll_on_its_way_does_not_write_the_old_position_back(tmp_path: Path) -> None:
    desk = Desk(tmp_path)
    desk.box.poll()
    desk.fake.add("mine", eml())
    desk.meanwhile = desk.path.unlink
    desk.box.poll()
    assert not desk.path.exists()
    desk.meanwhile = None
    desk.box.poll()  # as after connecting again: from the beginning
    assert len(desk.stored) == 2 and desk.path.exists()


def answer(query: str) -> tuple[int, str, oauth._Listener]:
    listener = oauth._Listener("s3cret")  # noqa: SLF001
    thread = threading.Thread(target=listener.handle_request)
    thread.start()
    try:
        with urllib.request.urlopen(f"{listener.redirect_uri}/?{query}", timeout=5) as r:  # noqa: S310
            return r.status, r.read().decode(), listener
    finally:
        thread.join()
        listener.server_close()


def test_the_page_does_not_claim_a_connection_that_was_refused_or_is_not_checked_yet() -> None:
    status, text, listener = answer("state=s3cret&error=access_denied")
    assert status == 200 and "not given" in text and listener.result is not None
    status, text, _ = answer("state=s3cret&code=abc")
    assert status == 200 and "is connected" not in text and "terminal" in text


def test_the_sign_in_port_is_not_shared() -> None:
    listener = oauth._Listener("s")  # noqa: SLF001
    try:
        assert listener.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0
        assert listener.server_address[0] == "127.0.0.1"
    finally:
        listener.server_close()


class Leaky:
    """An error whose text repeats what it was working on, as database and HTTP errors do."""

    def quarantine(self, ref: str) -> str:
        raise RuntimeError(f"could not move {ref}")

    restore = quarantine


def test_unexpected_failures_are_logged_by_class_only(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.response.service import MailWork

    engine = create_engine(f"sqlite:///{tmp_path / 'l.db'}")
    db.Base.metadata.create_all(engine)
    runner = MailQuarantineRunner(engine, {"gmail": Leaky()}, interval=0.001)
    work: Any = [MailWork(__import__("uuid").uuid4(), "APPROVED", "gmail", "PRIVATEID")]
    monkeypatch.setattr("core.mailbox.quarantine.service.mail_work", lambda _e: work)
    caplog.set_level(logging.DEBUG)
    runner.poll_once()

    def boom() -> int:
        runner._stop.set()  # noqa: SLF001
        raise RuntimeError("PRIVATEID in a statement")

    monkeypatch.setattr(runner, "poll_once", boom)
    runner._loop()  # noqa: SLF001

    def fail() -> None:
        raise RuntimeError("PRIVATEID in a statement")

    box: Any = type("Box", (), {"poll": staticmethod(fail)})()
    monkeypatch.setattr(TokenFile, "load", lambda _self: "r")
    MailboxService(box, TokenFile(tmp_path, "r"), None, 1.0, wait=lambda _s: True)._run()  # noqa: SLF001
    assert caplog.text.count("RuntimeError") == 3
    assert "PRIVATEID" not in caplog.text

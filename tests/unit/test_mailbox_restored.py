"""A message you restored is one you decided about. Outlook gives it a new id when it moves back, so
the poller took it for new mail: judged, announced and proposed for quarantine a second time."""

import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from graphhelp import FakeGraph
from mailhelp import analyze, eml
from mailwritehelp import FakeGraphWrite
from sqlalchemy import create_engine

from core.contracts import EventSource, VerdictState
from core.db import models as db
from core.db.store import save_email_analysis
from core.email.engine import EmailAnalysis, unscored
from core.mailbox.gmail import make_client
from core.mailbox.graph import GraphClient
from core.mailbox.oauth import Tokens, TokenSource
from core.mailbox.service import MailboxService
from core.mailbox.sync import Mailbox, State
from core.mailbox.tokens import TokenFile
from core.mailbox.wiring import build_quarantine, follow_links
from core.mailbox.write import GraphMover, make_write_client
from core.response import service
from core.response.machine import Event


def test_a_restored_outlook_message_is_not_new_mail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inbox, folders = FakeGraph(), FakeGraphWrite()
    stored: list[EmailAnalysis] = []
    box = Mailbox(
        GraphClient(lambda: "t", make_client(httpx.MockTransport(inbox._handle))),  # noqa: SLF001
        analyze, stored.append, State(tmp_path / "state.json"), 2,
        fetch_gap=0, sleep=lambda _s: None,
    )  # fmt: skip
    source: Any = TokenSource(
        make_client(), "cid", None, lambda: "r", refresher=lambda _r: Tokens("t", 9e12, None)
    )
    mailbox = MailboxService(
        box, TokenFile(tmp_path, "r"), None, 1.0, name="outlook", write_source=source
    )
    engine = create_engine(f"sqlite:///{tmp_path / 'l.db'}")
    db.Base.metadata.create_all(engine)
    client = make_write_client(folders.transport())
    monkeypatch.setattr("core.mailbox.wiring.GraphMover", lambda token: GraphMover(token, client))
    runner = build_quarantine([mailbox], engine)
    assert runner is not None

    raw = eml()
    inbox.add("MSG", raw)
    folders.add("MSG")
    box.poll()
    a = unscored(uuid.uuid4(), "0" * 64, VerdictState.UNKNOWN, "x", "x")
    save_email_analysis(engine, a, EventSource.EMAIL)
    action = service.create_pending_mail(engine, a.report.verdict.id, "outlook", "MSG")
    for event in (Event.APPROVE, Event.RESTORE):
        service.transition(engine, action, event, "user")
        assert runner.poll_once() == 1
    back = next(iter(folders.messages))
    assert back != "MSG"
    inbox.add(back, raw)  # the same message, in the inbox again, under its new id
    inbox.add("other", eml(subject="something else"))
    box.poll()
    assert len(stored) == 2 and box.stats.analysed == 2  # MSG and the other one, not the return


def test_a_link_follower_that_fails_does_not_undo_a_stored_message() -> None:
    """The optional page opener refuses work while it shuts down: the message was already stored, so
    an error here made the poller store it again, and in the end call it unreadable."""

    def closed(_url: str) -> None:
        raise RuntimeError("cannot schedule new futures after shutdown")

    a = analyze(eml(html='<a href="https://some-site.test/x">x</a>'))
    assert any(link.normalized_url for link in a.report.links)
    follow_links(a, closed)

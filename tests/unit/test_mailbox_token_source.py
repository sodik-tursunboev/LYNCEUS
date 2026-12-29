"""The access token in memory must not outlive the sign-in it came from, and a passing failure at
the token endpoint must not be mistaken for a lost permission."""

import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from mailwritehelp import FakeGmailWrite
from sqlalchemy import create_engine

from core.contracts import EventSource, VerdictState
from core.db import models as db
from core.db.store import save_email_analysis
from core.email.engine import unscored
from core.mailbox import oauth
from core.mailbox.gmail import GmailError, make_client
from core.mailbox.oauth import OAuthError, Tokens, TokenSource
from core.mailbox.quarantine import MailQuarantineRunner
from core.mailbox.write import GmailMover, make_write_client
from core.response import service
from core.response.machine import Event

MODIFY = "https://www.googleapis.com/auth/gmail.modify"


class Desk:
    """A token file (in memory) and a token endpoint that names the sign-in it answers for."""

    def __init__(self, stored: str | None = "a1", rotate: bool = False) -> None:
        self.stored = stored
        self.rotate = rotate
        self.used: list[str] = []
        self.during: Any = None  # called while the refresh request is on its way
        self.now = 1000.0
        self.source = TokenSource(
            make_client(httpx.MockTransport(lambda _r: httpx.Response(500))), "cid", None,
            lambda: self.stored, lambda: self.now, refresher=self.refresh, store=self.save,
        )  # fmt: skip

    def refresh(self, token: str) -> Tokens:
        self.used.append(token)
        if self.during:
            self.during()
        new = f"{token[0]}{int(token[1:]) + 1}" if self.rotate else None
        return Tokens(f"access-of-{token[0]}", self.now + 3600, new)

    def save(self, token: str) -> None:
        self.stored = token


@pytest.mark.parametrize("rotate", [False, True])
def test_a_withdrawn_permission_stops_working_at_once_not_when_the_token_runs_out(
    rotate: bool,
) -> None:
    desk = Desk(rotate=rotate)
    assert desk.source() == "access-of-a"
    desk.stored = None  # `disconnect` in another process
    with pytest.raises(GmailError) as e:
        desk.source()
    assert e.value.kind == "auth" and desk.source.last_error == "revoked"


def test_another_sign_in_is_used_at_once() -> None:
    desk = Desk()
    assert desk.source() == "access-of-a"
    desk.stored = "b1"  # `connect` with another account in another process
    assert desk.source() == "access-of-b"


@pytest.mark.parametrize("rotate", [False, True])
def test_an_unchanged_sign_in_still_asks_only_once(rotate: bool) -> None:
    desk = Desk(rotate=rotate)
    assert [desk.source() for _ in range(4)] == ["access-of-a"] * 4
    assert desk.used == ["a1"]
    desk.now += 3600
    desk.source()
    assert desk.used == (["a1", "a2"] if rotate else ["a1", "a1"])


@pytest.mark.parametrize("meanwhile", [None, "b1"])
def test_a_refresh_on_its_way_does_not_bring_back_a_sign_in_that_was_removed(
    meanwhile: str | None,
) -> None:
    desk = Desk(rotate=True)
    desk.during = lambda: setattr(desk, "stored", meanwhile)
    with pytest.raises(GmailError):
        desk.source()
    assert desk.stored == meanwhile  # not written over with the old account's new token
    desk.during = None
    if meanwhile:
        assert desk.source() == "access-of-b"


@pytest.mark.parametrize("status", [500, 503, 429])
def test_a_token_endpoint_that_is_down_is_a_passing_failure(status: int) -> None:
    http = make_client(httpx.MockTransport(lambda _r: httpx.Response(status, json={"error": "x"})))
    with pytest.raises(GmailError) as e:
        TokenSource(http, "cid", None, lambda: "r")()
    assert e.value.kind == "network"


@pytest.mark.parametrize(
    ("status", "body"),
    [(400, {"error": "invalid_grant"}), (401, {"error": "invalid_client"}), (200, {})],
)
def test_a_real_refusal_is_still_one(status: int, body: dict[str, str]) -> None:
    http = make_client(httpx.MockTransport(lambda _r: httpx.Response(status, json=body)))
    with pytest.raises(GmailError) as e:
        TokenSource(http, "cid", None, lambda: "r")()
    assert e.value.kind == "auth"


def test_an_approved_move_waits_out_a_network_blip_at_the_token_endpoint(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'l.db'}")
    db.Base.metadata.create_all(engine)
    a = unscored(uuid.uuid4(), "0" * 64, VerdictState.UNKNOWN, "x", "x")
    save_email_analysis(engine, a, EventSource.EMAIL)
    action = service.create_pending_mail(engine, a.report.verdict.id, "gmail", "MSG1")
    service.transition(engine, action, Event.APPROVE, "user")
    online = {"yes": False}

    def endpoint(_request: httpx.Request) -> httpx.Response:
        if not online["yes"]:
            raise httpx.ConnectError("no route")
        return httpx.Response(200, json={"access_token": "t", "expires_in": 3600, "scope": MODIFY})

    http = make_client(httpx.MockTransport(endpoint))
    source = TokenSource(
        http, "cid", None, lambda: "r",
        refresher=lambda r: oauth.refresh_access(http, "cid", None, r, write=True),
    )  # fmt: skip
    fake = FakeGmailWrite()
    fake.add("MSG1")
    clock = {"t": 0.0}
    runner = MailQuarantineRunner(
        engine,
        {"gmail": GmailMover(source, make_write_client(fake.transport()))},
        clock=lambda: clock["t"],
    )
    runner.poll_once()
    found = service.get_action(engine, action)
    assert found and found["state"] == "APPROVED"  # it was FAILED (mail_auth): "connect again"
    online["yes"], clock["t"] = True, 1000.0
    assert runner.poll_once() == 1
    found = service.get_action(engine, action)
    assert found and found["state"] == "APPLIED"


def test_the_error_carries_no_answer_text() -> None:
    secret = {"error": "server_error", "error_description": "token 1//SECRET was odd"}
    http = make_client(httpx.MockTransport(lambda _r: httpx.Response(500, json=secret)))
    with pytest.raises(OAuthError) as e:
        oauth.refresh_access(http, "cid", None, "1//SECRET")
    assert "SECRET" not in repr(e.value) + str(e.value.__context__ or "")

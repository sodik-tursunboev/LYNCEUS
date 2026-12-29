"""`python -m core.mailbox poll` is a look from a terminal. It has no database and no toasts, so a
message it judges must still be new to the core: otherwise that verdict is stored nowhere, nobody
is told and nothing is proposed."""

import json
from pathlib import Path

import httpx
import pytest
from gmailhelp import FakeGmail
from mailhelp import PHISH_LINK, analyze, eml

from core.email.engine import EmailAnalysis
from core.mailbox import __main__ as cli
from core.mailbox import wiring
from core.mailbox.gmail import GmailClient, make_client
from core.mailbox.sync import Mailbox, State
from core.mailbox.tokens import TokenFile

READ = "https://www.googleapis.com/auth/gmail.readonly"


@pytest.mark.parametrize("known", [False, True])
def test_a_poll_from_the_terminal_leaves_the_mail_for_the_core(
    known: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = FakeGmail()

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "oauth2.googleapis.com":
            body = {"access_token": "t", "expires_in": 3600, "scope": READ}
            return httpx.Response(200, json=body)
        return fake._handle(request)  # noqa: SLF001

    stored: list[EmailAnalysis] = []
    state = tmp_path / "mailbox" / "gmail-state.json"

    def core() -> Mailbox:
        """The core as it starts: its position and seen ids come from the state file."""
        return Mailbox(
            GmailClient(lambda: "t", make_client(httpx.MockTransport(answer))), analyze,
            stored.append, State(state), 2, fetch_gap=0, sleep=lambda _s: None,
        )  # fmt: skip

    if known:  # the core ran before, and is stopped now
        core().poll()
    before = state.read_text() if known else None
    fake.add("m1", eml(html=PHISH_LINK))

    monkeypatch.setenv("LYNCEUS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("LYNCEUS_GMAIL_CLIENT_ID", "cid")
    monkeypatch.setattr(
        TokenFile, "load", lambda self: "r" if "write" not in str(self.path) else None
    )
    monkeypatch.setattr(wiring, "make_client", lambda: make_client(httpx.MockTransport(answer)))
    monkeypatch.setattr(wiring, "analyze_message", lambda raw, link_analyzer=None: analyze(raw))
    assert cli.main(["poll"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["analysed"] == 1 and shown["flagged"][0]["state"] == "SUSPICIOUS"
    assert (state.read_text() if state.exists() else None) == before

    core().poll()
    assert len(stored) == 1  # it was 0: the message was already "done"


@pytest.mark.parametrize("text", ["null", "[]", '{"seen": null}', '{"attempts": 3}', "{", '"x"'])
def test_a_damaged_state_file_starts_over_instead_of_failing(tmp_path: Path, text: str) -> None:
    path = tmp_path / "state.json"
    path.write_text(text)
    state = State(path)
    assert list(state.seen) == [] and state.attempts == {}

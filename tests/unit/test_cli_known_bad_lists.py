"""The command line uses the known-bad hash lists, as the running core does: an attachment on a list
must not be MALICIOUS in the core and merely unknown at the prompt."""

import hashlib
import json
from collections.abc import Iterator
from email.message import EmailMessage
from pathlib import Path

import pytest
from mailhelp import in_process, in_process_inspect

from core import hashlists
from core.cli import main
from core.email import engine

DATA = b"just a note, but these bytes are on a list"


@pytest.fixture(autouse=True)
def sandbox_and_lists(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(engine, "run_sandbox", in_process)
    monkeypatch.setattr(engine, "run_inspect", in_process_inspect)
    yield
    hashlists.configure(None)


def test_a_listed_attachment_is_named_at_the_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    hashlists.write_list(tmp_path / "hashes", "mine", [hashlib.sha256(DATA).hexdigest()])
    monkeypatch.setenv("LYNCEUS_DATA_DIR", str(tmp_path))
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "a@sender.test", "b@rcpt.test", "note"
    m.set_content("see the note")
    m.add_attachment(DATA, maintype="application", subtype="octet-stream", filename="note.bin")
    path = tmp_path / "m.eml"
    path.write_bytes(m.as_bytes())
    assert main(["analyze-eml", str(path), "--json"]) == 0
    verdict = json.loads(capsys.readouterr().out)["verdict"]
    assert verdict["state"] == "MALICIOUS", verdict["explanation"]

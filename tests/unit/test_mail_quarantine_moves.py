"""Moves that went wrong when the mailbox changed under a running core (a deleted label or folder,
another account, a message in the trash) or when the database failed right after a move. Against the
fakes; how Google and Microsoft really answer is not shown here."""

import uuid
from pathlib import Path

import pytest
from mailwritehelp import FakeGmailWrite, FakeGraphWrite
from sqlalchemy import create_engine, select
from sqlalchemy.exc import OperationalError

from core.contracts import EventSource, VerdictState
from core.db import models as db
from core.db.store import save_email_analysis
from core.email.engine import unscored
from core.mailbox.gmail import GmailError
from core.mailbox.quarantine import MailQuarantineRunner
from core.mailbox.write import GmailMover, GraphMover, make_write_client
from core.response import service
from core.response.machine import Event

LABEL = "LYNCEUS-Quarantine"
FOLDER = "lynceus quarantine"


def gmail(fake: FakeGmailWrite) -> GmailMover:
    return GmailMover(lambda: "t", make_write_client(fake.transport()))


def graph(fake: FakeGraphWrite) -> GraphMover:
    return GraphMover(lambda: "t", make_write_client(fake.transport()))


def test_gmail_a_label_deleted_while_running_is_made_again() -> None:
    fake = FakeGmailWrite()
    fake.add("a")
    fake.add("b")
    mover = gmail(fake)
    mover.quarantine("a")
    old = fake.labels.pop(LABEL)  # you deleted it; Gmail may give the number to another label
    fake.labels["Holiday"] = old
    mover.quarantine("b")
    assert fake.messages["b"] == {fake.labels[LABEL]} != {old}


def test_outlook_a_folder_deleted_while_running_is_made_again() -> None:
    """The old id then names a folder inside Deleted Items: a message moved there would be emptied
    with it."""
    fake = FakeGraphWrite()
    fake.add("a")
    fake.add("b")
    mover = graph(fake)
    mover.quarantine("a")
    trashed = fake.folders.pop(FOLDER)
    fake.folders["(in deleted items)"] = trashed
    where = fake.messages[mover.quarantine("b")]
    assert where == fake.folders[FOLDER] != trashed


def test_gmail_label_ids_of_todays_length_and_names_in_another_case() -> None:
    fake = FakeGmailWrite()
    fake.add("a")
    fake.labels["lynceus-quarantine"] = "Label_7354083497498759436"
    mover = gmail(fake)
    mover.quarantine("a")
    assert fake.messages["a"] == {"Label_7354083497498759436"}
    assert LABEL not in fake.labels  # Gmail refuses a second name that differs only in case
    mover.restore("a")
    assert fake.messages["a"] == {"INBOX"}


@pytest.mark.parametrize("place", ["TRASH", "SPAM"])
def test_gmail_a_message_you_threw_away_is_not_called_restored(place: str) -> None:
    fake = FakeGmailWrite()
    fake.add("a")
    mover = gmail(fake)
    mover.quarantine("a")
    fake.messages["a"].add(place)
    with pytest.raises(GmailError) as e:
        mover.restore("a")
    assert e.value.kind == "not_found" and "INBOX" not in fake.messages["a"]


class Case:
    def __init__(self, tmp: Path, fake: FakeGraphWrite) -> None:
        self.engine = create_engine(f"sqlite:///{tmp / 'l.db'}")
        db.Base.metadata.create_all(self.engine)
        self.restored: list[tuple[str, str]] = []
        self.runner = MailQuarantineRunner(
            self.engine,
            {"outlook": graph(fake)},
            on_restored=lambda provider, ref: self.restored.append((provider, ref)),
        )
        a = unscored(uuid.uuid4(), "0" * 64, VerdictState.UNKNOWN, "x", "x")
        save_email_analysis(self.engine, a, EventSource.EMAIL)
        self.id = service.create_pending_mail(self.engine, a.report.verdict.id, "outlook", "MSG")
        service.transition(self.engine, self.id, Event.APPROVE, "user")

    def row(self) -> tuple[str, str | None]:
        with self.engine.connect() as c:
            r = c.execute(
                select(db.Action.state, db.Action.mail_ref).where(db.Action.id == self.id)
            ).one()
        return r.state, r.mail_ref

    def poll_with_a_dead_database(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def locked(*_a: object, **_k: object) -> None:
            raise OperationalError("UPDATE", {}, Exception("database is locked"))

        with monkeypatch.context() as m:
            m.setattr(service, "transition", locked)
            with pytest.raises(OperationalError):
                self.runner.poll_once()


def test_outlook_a_database_error_right_after_a_move_loses_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeGraphWrite()
    fake.add("MSG")
    case = Case(tmp_path, fake)
    case.poll_with_a_dead_database(monkeypatch)
    moved = next(iter(fake.messages))
    assert moved != "MSG" and case.row() == ("APPROVED", "MSG")
    assert case.runner.poll_once() == 1
    assert case.row() == ("APPLIED", moved)  # it was FAILED (message_gone), with no way back
    service.transition(case.engine, case.id, Event.RESTORE, "user")
    case.poll_with_a_dead_database(monkeypatch)
    assert case.runner.poll_once() == 1
    assert case.row() == ("RESTORED", None)
    assert list(fake.messages.values()) == [fake.folders["inbox"]]
    assert len([p for m, p in fake.calls("POST") if p.endswith("/move")]) == 2
    assert case.restored == [("outlook", next(iter(fake.messages)))]  # once, with its new id

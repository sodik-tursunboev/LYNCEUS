"""The record says who did what: a console session is not the agent, and a burst of wrong tokens is
in the audit log when it happens, not only if another one follows."""

import hashlib
import threading
from pathlib import Path
from typing import Any

import filehelp as fh
import pytest
from fastapi.testclient import TestClient
from mailhelp import in_process_file
from sqlalchemy import create_engine, select

from core import hashlists
from core.api import app as app_module
from core.config import Settings
from core.db import models as db
from core.files import engine as file_engine

TOKEN = "test-token-for-unit-tests"  # pragma: allowlist secret
AGENT = {"Authorization": f"Bearer {TOKEN}"}
OCTET = {"Content-Type": "application/octet-stream", "X-Lynceus-Name": "x.pdf"}
DATA = fh.PDF_PLAIN
SHA = hashlib.sha256(DATA).hexdigest()


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
    monkeypatch.setattr(file_engine, "run_inspect_bytes", in_process_file)
    hashlists.write_list(tmp_path / "d" / "hashes", "mine", [SHA])
    url = f"sqlite:///{tmp_path / 'l.db'}"
    engine = create_engine(url)
    db.Base.metadata.create_all(engine)
    settings = Settings(_env_file=None, api_token=TOKEN, database_url=url, data_dir=tmp_path / "d")
    return app_module.create_app(settings), engine


def console(c: TestClient) -> dict[str, str]:
    r = c.post("/v1/console/session", json={}, headers=AGENT)
    return {"Authorization": f"Bearer {r.json()['token']}"}


def rows(engine: Any, column: Any) -> list[Any]:
    with engine.connect() as c:
        return list(c.scalars(select(column)))


@pytest.mark.parametrize("route", ["analyze", "check"])
def test_a_console_upload_is_not_recorded_as_the_agents(world: tuple[Any, Any], route: str) -> None:
    app, engine = world
    c = TestClient(app, base_url="http://127.0.0.1")

    def send(who: dict[str, str], ref: str) -> Any:
        if route == "analyze":
            h = who | OCTET | {"X-Lynceus-File-Id": ref}
            return c.post("/v1/files/analyze", content=DATA, headers=h).json()
        body = {"name": "x.pdf", "size": len(DATA), "sha256": SHA, "file_ref": ref}
        return c.post("/v1/files/check", json=body, headers=who).json()

    mine = send(console(c), "a" * 32)
    assert mine["verdict"]["state"] == "MALICIOUS" and mine["action_id"] is None
    assert rows(engine, db.Event.source) == ["API"] and rows(engine, db.Action.id) == []
    agents = send(AGENT, "a" * 32)  # the id was not taken by the console
    assert agents["action_id"] and sorted(rows(engine, db.Event.source)) == ["AGENT", "API"]


def failures(engine: Any) -> list[int]:
    with engine.connect() as c:
        found = c.execute(select(db.AuditLog.action, db.AuditLog.detail))
        return [d["count"] for a, d in found if a == "api.auth_failed"]


def test_a_burst_of_wrong_tokens_is_audited_at_once_and_counted(
    world: tuple[Any, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, engine = world
    clock = [6_000_000.0]
    monkeypatch.setattr(app_module.time, "time", lambda: clock[0])
    wrong = {"Authorization": "Bearer " + "x" * 30}
    with TestClient(app, base_url="http://127.0.0.1") as c:
        c.get("/v1/events", headers=wrong)
        assert failures(engine) == [1]
        for _ in range(4):
            c.get("/v1/events", headers=wrong)
        assert failures(engine) == [1]  # one row now, the others together
        clock[0] += 61
        c.get("/v1/events", headers=wrong)
        assert sorted(failures(engine)) == [1, 1, 4]
        c.get("/v1/events", headers=wrong)
        c.get("/v1/events", headers=wrong)
    assert sum(failures(engine)) == 8  # the last minute is written when the core stops


def test_the_file_lookups_audit_row_is_not_written_on_the_event_loop(
    world: tuple[Any, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Reputation:
        async def ask(self, _digest: str) -> tuple[None, str]:
            self.loop_thread = threading.get_ident()
            return None, "unknown"

        async def aclose(self) -> None: ...

    rep, wrote = Reputation(), []

    def record(*a: Any) -> str:
        wrote.append((a[3], threading.get_ident()))
        return "file"

    monkeypatch.setattr(app_module, "build_file_reputation", lambda _s: rep)
    monkeypatch.setattr(app_module.audit, "record_anywhere", record)
    app = app_module.create_app(Settings(_env_file=None, api_token=TOKEN, data_dir=tmp_path))
    with TestClient(app, base_url="http://127.0.0.1") as c:
        body = {"name": "setup.exe", "size": 5, "sha256": "0" * 64}
        assert c.post("/v1/files/check", json=body, headers=AGENT).status_code == 200
    threads = [t for action, t in wrote if action == "file.reputation"]
    assert threads and rep.loop_thread not in threads

"""Storage that hangs (a paused database container) must not cost the caller the verdict, just as
storage that fails does not."""

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from core.api import app as app_module
from core.config import Settings
from core.db import models as db

TOKEN = "test-token-for-unit-tests"  # pragma: allowlist secret
AUTH = {"Authorization": f"Bearer {TOKEN}"}
BAD = {"url": "https://paypal-login.test/"}


@pytest.fixture
def silent_server() -> Iterator[int]:
    """Accepts connections and never says a word."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(20)
        yield s.getsockname()[1]


def client(url: str) -> TestClient:
    settings = Settings(_env_file=None, api_token=TOKEN, database_url=url)  # type: ignore[arg-type]
    return TestClient(app_module.create_app(settings), base_url="http://127.0.0.1")


def test_a_database_that_never_answers_does_not_hold_the_verdict(
    silent_server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_module, "STORE_URL_SECONDS", 0.3)
    monkeypatch.setattr(app_module, "CONNECT_SECONDS", 2)
    c = client(f"postgresql+psycopg://u@127.0.0.1:{silent_server}/d")
    began = time.monotonic()
    r = c.post("/v1/urls/analyze", json=BAD, headers=AUTH)
    assert time.monotonic() - began < 2
    assert r.status_code == 200
    assert r.json()["verdict"]["state"] == "MALICIOUS" and r.json()["persisted"] is False


def test_hung_saves_do_not_use_up_the_threads_that_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = f"sqlite:///{tmp_path / 'l.db'}"
    db.Base.metadata.create_all(create_engine(url))
    release = threading.Event()
    monkeypatch.setattr(app_module, "STORE_URL_SECONDS", 0.05)
    monkeypatch.setattr(app_module, "save_analysis", lambda *a: release.wait(30))
    before = set(threading.enumerate())
    c = client(url)
    try:
        for _ in range(12):
            r = c.post("/v1/urls/analyze", json=BAD, headers=AUTH)
            assert r.status_code == 200 and r.json()["persisted"] is False
        assert c.get("/health").status_code == 200
        assert sum(t.name.startswith("store") for t in set(threading.enumerate()) - before) <= 4
    finally:
        release.set()


def test_the_urls_own_connect_timeout_is_kept() -> None:
    from sqlalchemy import event

    seen: list[dict[str, object]] = []
    for query in ("", "?connect_timeout=1"):
        engine = app_module._engine(f"postgresql+psycopg://u@127.0.0.1:9/d{query}")

        def stop(_d: object, _r: object, _a: object, params: dict[str, object]) -> None:
            seen.append(dict(params))
            raise RuntimeError("not connecting")

        event.listen(engine, "do_connect", stop)
        with pytest.raises(RuntimeError):
            engine.connect()
    assert [int(str(p["connect_timeout"])) for p in seen] == [app_module.CONNECT_SECONDS, 1]
    assert app_module._engine("sqlite://").connect()  # no PostgreSQL option reaches SQLite

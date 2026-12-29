"""A secrets store that is there but cannot be read is never written over: saving one key used to
throw away all the others. DPAPI is Windows only, so a reversible stand-in is used here."""

import json
import logging
from pathlib import Path

import pytest

from core import secrets
from core.config import DpapiSource, Settings

KEY = "a-key-of-some-length-1234"  # pragma: allowlist secret


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(secrets, "protect", lambda data: data[::-1])
    monkeypatch.setattr(secrets, "unprotect", lambda blob: blob[::-1])
    path = tmp_path / "s.json"
    monkeypatch.setattr(secrets, "STORE", path)
    secrets.put("api_token", KEY)
    secrets.put("urlhaus_auth_key", KEY)
    return path


@pytest.mark.parametrize(
    "damage", [b"{cut off", b"[]", b'{"v": 1}', b'{"secrets": ["x"]}', b"\xff"]
)
def test_a_damaged_store_is_not_written_over(
    store: Path, damage: bytes, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    store.write_bytes(damage)
    with pytest.raises(OSError, match="s.json"):
        secrets.put("virustotal_api_key", KEY)
    with pytest.raises(OSError, match="s.json"):
        secrets.remove("api_token")
    monkeypatch.setattr(secrets.getpass, "getpass", lambda _: pytest.fail("asked for the key"))
    assert secrets.main(["set", "virustotal_api_key"]) == 2
    assert "Nothing was changed" in capsys.readouterr().err
    assert store.read_bytes() == damage


def test_a_store_that_is_locked_is_not_taken_for_an_empty_one(
    store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kept = store.read_bytes()

    def locked(*_a: object, **_k: object) -> str:
        raise PermissionError("used by another process")

    with monkeypatch.context() as m:
        m.setattr(Path, "read_text", locked)
        with pytest.raises(OSError, match="PermissionError"):
            secrets.put("virustotal_api_key", KEY)
    assert store.read_bytes() == kept and set(secrets.load()) == {"api_token", "urlhaus_auth_key"}


def test_a_store_saved_with_a_byte_order_mark_still_opens(store: Path) -> None:
    store.write_bytes(b"\xef\xbb\xbf" + store.read_bytes())
    secrets.put("virustotal_api_key", KEY)
    assert len(secrets.load()) == 3


@pytest.mark.parametrize("damage", ['{"secrets": ["x"]}', "{cut off"])
def test_the_core_starts_with_a_damaged_store_and_says_so(
    store: Path, damage: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    store.write_text(damage, encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        assert secrets.load() == {}
    assert "s.json" in caplog.text and KEY not in caplog.text
    monkeypatch.setattr("core.config.os.name", "nt")
    assert DpapiSource(Settings)() == {}


def test_the_first_secret_makes_the_store(tmp_path: Path, store: Path) -> None:
    fresh = tmp_path / "new.json"
    secrets.put("api_token", KEY, fresh)
    assert secrets.load(fresh) == {"api_token": KEY}
    assert KEY not in json.dumps(fresh.read_text(encoding="utf-8"))

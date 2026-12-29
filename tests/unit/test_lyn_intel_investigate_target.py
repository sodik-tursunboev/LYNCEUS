"""`investigate` promises to open no socket. On Windows `//host/x` is also a network share, and only
asking whether such a file exists connects to the host and offers it your sign-in."""

from pathlib import Path

import pytest

from core.investigate import investigate


def test_an_address_without_its_scheme_is_never_looked_up_as_a_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    asked: list[str] = []
    real = Path.is_file

    def is_file(self: Path, **kw: bool) -> bool:
        asked.append(str(self))
        return real(self, **kw)

    monkeypatch.setattr(Path, "is_file", is_file)
    dossier = investigate("//paypal-login.test/x")
    assert not [a for a in asked if "paypal-login" in a]
    assert dossier["target"]["kind"] == investigate("https://paypal-login.test/x")["target"]["kind"]

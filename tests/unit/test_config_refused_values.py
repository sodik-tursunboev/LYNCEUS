"""The error for a refused setting is printed at start and lands in the agent's log: it names the
setting and never repeats the value."""

import pytest

from core.config import Settings


def test_a_refused_token_is_not_repeated(monkeypatch: pytest.MonkeyPatch) -> None:
    refused = "hunter2" + "hunter2"
    monkeypatch.setenv("LYNCEUS_API_TOKEN", refused)
    with pytest.raises(ValueError, match="too short") as e:
        Settings(_env_file=None)
    assert "api_token" in str(e.value).lower() and "hunter2" not in str(e.value) + repr(e.value)

"""The learned model's file is data: a damaged or missing one must be visible and must neither break
every URL verdict nor flag every domain."""

import json
import logging
import shutil
from pathlib import Path
from typing import Any

import pytest

from core.learn import model
from core.urls.parse import ParsedUrl, parse_url
from rules.url import data


def header(tmp_path: Path, **changes: Any) -> Path:
    path = tmp_path / "url_host.json"
    meta = json.loads(model.DEFAULT.read_text(encoding="utf-8"))
    path.write_text(json.dumps(meta | changes), encoding="utf-8")
    shutil.copy(model.DEFAULT.with_suffix(".bin"), path.with_suffix(".bin"))
    return path


def test_the_shipped_model_loads(tmp_path: Path) -> None:
    u = parse_url("https://example.com/")
    loaded = model.current(header(tmp_path))
    assert loaded is not None and isinstance(u, ParsedUrl)
    assert loaded.probability(u)[0] < loaded.threshold


@pytest.mark.parametrize(
    "changes",
    [
        {"bias": None},
        {"threshold": float("nan")},  # `p < NaN` is false: every domain was flagged
        {"threshold": 0},
        {"bias": float("nan")},
        {"scale": float("inf")},
        {"sha256": "0" * 64},
    ],
)
def test_a_damaged_header_turns_the_model_off_and_says_so(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, changes: dict[str, Any]
) -> None:
    path = header(tmp_path, **changes)
    with caplog.at_level(logging.WARNING):
        assert model.current(path) is None
        assert model.current(path) is None
    assert [r.message for r in caplog.records if "learned domain model is off" in r.message] == [
        caplog.records[0].message
    ]


def test_a_header_that_is_not_an_object_is_not_an_exception(tmp_path: Path) -> None:
    path = header(tmp_path)
    path.write_text("[]", encoding="utf-8")
    assert model.current(path) is None


def test_the_ruleset_version_shows_a_changed_or_missing_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shipped = data.ruleset_version()
    shutil.copytree(data.HERE, tmp_path / "url")
    shutil.copytree(data.HERE.parent / "learned", tmp_path / "learned")
    monkeypatch.setattr(data, "HERE", tmp_path / "url")
    version = data.ruleset_version.__wrapped__
    assert version() == shipped
    weights = tmp_path / "learned" / "url_host.bin"
    weights.write_bytes(bytes(len(weights.read_bytes())))
    damaged = version()
    weights.unlink()
    assert len({shipped, damaged, version()}) == 3

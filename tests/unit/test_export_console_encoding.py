"""`python -m core.export > file` on Windows writes in the code page of the console. A site name
outside it must not end the export: whoever chose the name would choose what the SIEM never sees."""

import io
import json
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine

from core.contracts import EventSource
from core.db import models as db
from core.db.store import save_analysis
from core.detection.engine import analyze_url
from core.export import main


def test_a_site_name_outside_the_code_page_does_not_end_the_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = f"sqlite:///{tmp_path / 'l.db'}"
    engine = create_engine(url)
    db.Base.metadata.create_all(engine)
    name = "\u043f\u0440\u0438\u0432\u0435\u0442"
    first = analyze_url("https://a.example.com/")
    named = first.verdict.model_copy(update={"explanation": f"names {name}"})
    save_analysis(engine, first.model_copy(update={"verdict": named}), EventSource.API)
    save_analysis(engine, analyze_url("https://b.example.com/"), EventSource.API)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LYNCEUS_DATABASE_URL", url)
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="cp1252", newline="\r\n"))
    assert main([]) == 0
    sys.stdout.flush()
    lines = raw.getvalue().split(b"\n")
    assert len(lines) == 3 and not lines[-1] and b"\r" not in raw.getvalue()
    assert json.loads(lines[0])["lynceus"]["verdict"]["explanation"] == f"names {name}"

"""What the automatic page opener finds is stored, not only shown (deep review of core/detonate)."""

import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select

from core.contracts import VerdictState as V
from core.db import models as db
from core.detection.engine import UrlAnalysis, analyze_url
from core.detonate.auto import AutoOpener
from tests.unit.test_api_auto_open import BROWSER, RISKY, check, client, until_graver


def test_the_verdict_of_an_opened_browser_link_reaches_the_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    url = f"sqlite:///{tmp_path / 'lynceus.db'}"
    engine = create_engine(url)
    db.Base.metadata.create_all(engine)
    c, _ = client(
        monkeypatch, tmp_path, detonation=True, auto_detonation="browser", database_url=url
    )
    assert check(c, BROWSER)["persisted"]  # the address's own verdict, stored first

    def malicious() -> int:
        with engine.connect() as x:
            return [s for (s,) in x.execute(select(db.Verdict.state))].count("MALICIOUS")

    assert until_graver(c)["persisted"]  # the browser's next check, answered with the page verdict
    assert check(c, BROWSER)["persisted"]  # and the one after it
    end = time.monotonic() + 5
    while malicious() < 3 and time.monotonic() < end:
        time.sleep(0.05)
    assert malicious() >= 3  # the opening itself and both checks


def test_each_event_has_its_own_identifiers_and_the_same_findings() -> None:
    start = analyze_url(RISKY)
    assert start.evidence  # otherwise this test shows nothing
    graver = start.model_copy(
        update={
            "verdict": start.verdict.model_copy(update={"state": V.MALICIOUS, "risk_score": 95})
        }
    )
    recorded: list[UrlAnalysis] = []
    opener = AutoOpener(lambda raw, a: (graver, "ok"), lambda d, s, st: recorded.append(d))
    assert opener.consider(RISKY, start, "browser") and opener.wait_idle()
    given = [opener.deeper(start), opener.deeper(start)]
    opener.close()
    events = [start, *recorded, *[g for g in given if g is not None]]
    assert len(events) == 4
    assert len({e.verdict.id for e in events}) == 4
    assert len({e.verdict.artifact_id for e in events}) == 4
    assert len({x.id for e in events for x in e.evidence}) == 4 * len(start.evidence)
    for e in events:
        listed = {x.id for x in e.evidence}
        assert set(e.verdict.evidence_ids) == listed
        assert all(set(s.evidence_ids) <= listed for s in e.verdict.signals)
        assert [x.summary for x in e.evidence] == [x.summary for x in start.evidence]

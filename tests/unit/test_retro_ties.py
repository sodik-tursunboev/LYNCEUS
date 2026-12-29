"""Links of one message share a time, and a link to a bare address has no stored host: putting them
in order must not compare the missing host with a present one."""

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import create_engine

from core.contracts import ArtifactKind, EventSource
from core.db import models as db
from core.db.store import _write
from core.detection.engine import analyze_url
from core.email.engine import ExtractedRef
from core.retro import alerts, raise_alerts


def test_links_seen_at_the_same_moment_with_and_without_a_host(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'l.db'}")
    db.Base.metadata.create_all(engine)
    mail = analyze_url("http://sender.test/")
    sha = "a" * 64  # the same hash too, so only the hosts would be left to compare
    refs = [
        ExtractedRef(url_sha256=sha, host=h, registered_domain=h, position=i)
        for i, h in enumerate(("one.test", None, "two.test", None))
    ]
    _write(engine, mail.verdict, mail.evidence, ArtifactKind.EMAIL, "e" * 64, None,
           EventSource.EMAIL, refs)  # fmt: skip
    assert raise_alerts(engine, "phishtank", {sha}, set(), datetime.now(UTC)) == 1
    assert len(alerts(engine)) == 1

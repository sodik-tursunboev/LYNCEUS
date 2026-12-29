"""An audit row can never be removed, so a secret or an address that reaches one by mistake is
redacted first, in the database and in the file that stands in for it."""

from pathlib import Path

from sqlalchemy import create_engine, select

from core.db import audit
from core.db import models as db

SECRET = "zzz999abc"  # pragma: allowlist secret


def test_a_secret_never_reaches_an_audit_row_and_ordinary_details_are_kept(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'l.db'}")
    db.Base.metadata.create_all(engine)
    kept = {
        "with": "token", "count": 3, "by": "user", "page": "ok", "minutes": 15,
        "ref": "sha256:" + "a" * 64, "overridden_state": "MALICIOUS", "host_tag": "b" * 64,
    }  # fmt: skip
    slip = {"api_token": SECRET, "why": f"failed for https://site.test/reset?code={SECRET}"}
    assert audit.record_anywhere(engine, tmp_path, "core", "x", "y", kept | slip) == "database"
    assert audit.record_anywhere(None, tmp_path, "core", "x", "y", kept | slip) == "file"
    with engine.connect() as c:
        stored = c.scalar(select(db.AuditLog.detail))
    assert stored is not None and kept.items() <= stored.items()
    assert SECRET not in str(stored) + (tmp_path / "audit.jsonl").read_text(encoding="utf-8")

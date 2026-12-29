"""ADR-007: a copy of the database must not tell whether an address someone guesses is in it, and
the hashes stored before that are converted without being lost."""

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import filehelp as fh
import pytest
from mailhelp import analyze
from sqlalchemy import Engine, create_engine, func, insert, select, update
from test_file_engine import judge

from core import secrets
from core.contracts import EventSource
from core.db import hosts, store
from core.db import models as db
from core.detection.engine import analyze_url
from core.response import service
from core.retro import alerts, raise_alerts

PAGE = "https://paypal-login.test/signin"
PDF = fh.pdf_with_uris(PAGE)
MAIL = (
    b"From: a@sender.test\r\nTo: b@example.test\r\nSubject: hi\r\nContent-Type: text/html\r\n\r\n"
    b'<a href="' + PAGE.encode() + b'">www.paypal.com</a>'
)


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Engine:
    """A database, and a stand-in for DPAPI so that this also runs off Windows."""
    monkeypatch.setattr(hosts, "_dpapi", lambda: True)
    monkeypatch.setattr(secrets, "protect", lambda data: b"sealed" + data[::-1])
    monkeypatch.setattr(secrets, "unprotect", lambda data: data[6:][::-1])
    hosts.configure(tmp_path)
    made = create_engine(f"sqlite:///{tmp_path / 'l.db'}")
    db.Base.metadata.create_all(made)
    yield made  # type: ignore[misc]
    hosts.configure(None)


def dump(engine: Engine) -> str:
    with engine.connect() as c:
        return "\n".join(
            repr(r) for t in db.Base.metadata.sorted_tables for r in c.execute(select(t))
        )


def url_hash(address: str) -> str:
    url = analyze_url(address).url
    assert url is not None
    return url.url_sha256


def fill(engine: Engine) -> None:
    store.save_analysis(engine, analyze_url(PAGE), EventSource.API)
    store.save_file_analysis(engine, judge("a.pdf", PDF), EventSource.API)
    store.save_email_analysis(engine, analyze(MAIL), EventSource.API)


def test_a_guessed_address_cannot_be_found_in_a_copy_of_the_database(engine: Engine) -> None:
    fill(engine)
    text = dump(engine)
    assert url_hash(PAGE) not in text
    assert judge("a.pdf", PDF).sha256 in text  # a file's own hash stays: lists and people use it
    with engine.connect() as c:
        kinds = set(c.scalars(select(db.Evidence.kind)))
        links = c.scalars(select(db.ExtractedUrl.url_sha256)).all()
        page = c.scalar(select(db.Artifact.sha256).where(db.Artifact.kind == "URL"))
    assert {"url_rule", "link_rule"} <= kinds
    assert links and set(links) == {page}  # the same address still groups together


def test_the_person_still_finds_a_page_and_a_feed_still_matches(engine: Engine) -> None:
    fill(engine)
    known = url_hash(PAGE)
    assert service.latest_verdict_for_url(engine, known) is not None
    assert service.latest_verdict_for_url(engine, url_hash("https://other.test/")) is None
    now = datetime.now(UTC) + timedelta(seconds=1)
    assert raise_alerts(engine, "phishtank", {known}, set(), now) == 1
    assert raise_alerts(engine, "phishtank", {known}, set(), now) == 0  # not twice
    assert alerts(engine)[0]["match"] == "url" and known not in dump(engine)


def as_before(engine: Engine) -> None:
    """Put the plain hashes back, as an older version stored them."""
    plain, tagged = url_hash(PAGE), hosts.url_tag(url_hash(PAGE))
    with engine.begin() as c:
        for column in (db.Artifact.sha256, db.ExtractedUrl.url_sha256, db.Evidence.sha256):
            c.execute(update(column.class_).where(column == tagged).values(**{column.key: plain}))
        c.execute(
            update(db.Artifact).where(db.Artifact.ref == tagged).values(ref=f"sha256:{plain}")
        )


def test_hashes_stored_before_are_converted_and_still_found(engine: Engine, tmp_path: Path) -> None:
    fill(engine)
    after = dump(engine)
    as_before(engine)
    known = url_hash(PAGE)
    assert known in dump(engine)
    with engine.begin() as c:
        verdict = c.scalar(select(db.Verdict.id))
        now = datetime.now(UTC)
        for ref, feed in (
            (f"sha256:{known}", "openphish"),
            (f"sha256:{known}", "phishtank"),
            (f"url:{hosts.url_tag(known)}", "phishtank"),  # raised again after the upgrade
        ):
            c.execute(insert(db.RetroAlert).values(
                id=uuid.uuid4(), ref=ref, feed=feed, kind="url", verdict_id=verdict,
                first_seen_at=now, listed_at=now,
            ))  # fmt: skip
    hosts.configure(tmp_path)  # a restart
    assert hosts.seal_existing(engine, batch=2) > 0
    text = dump(engine)
    assert known not in text and all(line in text for line in after.splitlines())
    with engine.connect() as c:
        assert c.scalar(select(func.count()).select_from(db.RetroAlert)) == 2  # the twin is gone
    assert service.latest_verdict_for_url(engine, known) is not None
    assert hosts.seal_existing(engine) == 0  # once is enough


def test_nothing_is_converted_with_a_key_that_will_be_gone(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fill(engine)
    as_before(engine)
    before = dump(engine)

    def locked(_: bytes) -> bytes:
        raise OSError("another program holds the key file")

    with monkeypatch.context() as m:
        m.setattr(secrets, "unprotect", locked)
        hosts.configure(tmp_path)
        assert hosts.seal_existing(engine) == 0 and dump(engine) == before
    hosts.configure(tmp_path)  # the next start reads the key, and converts
    assert hosts.seal_existing(engine) > 0
    assert service.latest_verdict_for_url(engine, url_hash(PAGE)) is not None

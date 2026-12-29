"""Sites at rest (ADR-007, H1 A8): every stored text that can name a site is sealed with DPAPI.

What is sealed: an artifact's host, a rule's description, an evidence summary and a verdict's
explanation (they name hosts, e.g. "PayPal lookalike (paypa1.com)"), and a domain's name. Sealed
text is `h1:` + the DPAPI blob in base64, readable only by this Windows user on this computer: a
copied database, a backup or another account does not see the names. Lookups and grouping use a
keyed hash (HMAC-SHA-256) whose key is itself kept under DPAPI in the data folder (`hostkey.dpapi`).

The hash of a whole address is keyed too (`url_tag`: `artifacts.sha256` of a page,
`extracted_urls.url_sha256`, evidence about an address, `retro_alerts.ref`). A plain SHA-256 would
let someone holding a copy of the database hash an address they guess and see whether it is there.
The tag is made from the plain hash, so hashes stored before can be converted without the address,
and a threat feed is matched by tagging its hashes. Hashes of files and messages stay plain: they
are compared with lists and shown to the person.

Text written before sealing is read as it is (`reveal` passes it through) until
`python -m core.db.hosts seal-existing` (or the core at start) seals it. Audit rows are append-only,
so a host already written into an older audit row stays there; new rows carry the keyed hash.
Off Windows nothing is sealed (Lynceus runs on Windows only; the sandbox needs it).
"""

import base64
import hashlib
import hmac
import logging
import os
import secrets as random
import threading
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, delete, or_, select, update

PREFIX = "h1:"
URL_PREFIX = "u1:"  # tells a keyed address hash from a plain one
KEY_FILE = "hostkey.dpapi"
UNREADABLE = "(sealed by another Windows user)"
_lock = threading.Lock()
_directory: Path | None = None
_key: bytes | None = None
_kept = False  # the key is on disk: what is tagged with it can be found again after a restart


def _dpapi() -> bool:
    return os.name == "nt"


def configure(directory: Path | None) -> None:
    """Where the keyed-hash key lives (the core's data folder). Unconfigured: a key for this process
    only, so tests and one-off tools never write a key file."""
    global _directory, _key, _kept
    with _lock:
        _directory, _key, _kept = directory, None, False


def _tag_key() -> bytes:
    global _key, _kept
    with _lock:
        if _key is not None:
            return _key
        if _directory is None or not _dpapi():
            _key = random.token_bytes(32)
            return _key
        from core.secrets import protect, unprotect

        path = _directory / KEY_FILE
        try:
            try:
                _key = unprotect(path.read_bytes())
            except FileNotFoundError:
                fresh = random.token_bytes(32)
                _directory.mkdir(parents=True, exist_ok=True)
                tmp = path.with_name(KEY_FILE + ".new")
                tmp.write_bytes(protect(fresh))
                tmp.replace(path)
                _key = fresh
            _kept = True
        except OSError:
            # an unwritable or unreadable data folder must never stop a verdict or an audit record:
            # a key for this process only (lookups across restarts then miss; nothing is lost)
            logging.getLogger(__name__).warning(
                "the host key could not be kept; using one for this run"
            )
            _key = random.token_bytes(32)
        return _key


def seal(text: str | None) -> str | None:
    if text is None or text.startswith(PREFIX) or not _dpapi():
        return text
    from core.secrets import protect

    return PREFIX + base64.b64encode(protect(text.encode("utf-8"))).decode("ascii")


def reveal(text: str | None) -> str | None:
    if text is None or not text.startswith(PREFIX):
        return text  # written before sealing, or off Windows
    from core.secrets import unprotect

    try:
        return unprotect(base64.b64decode(text[len(PREFIX) :])).decode("utf-8")
    except (OSError, ValueError):
        return UNREADABLE


def tag(host: str | None) -> str | None:
    """The keyed hash of a host, for lookups and grouping: equal hosts give equal tags."""
    if host is None:
        return None
    return hmac.new(_tag_key(), host.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()


def url_tag(url_sha256: str) -> str:
    """The keyed hash of a whole address, made from its SHA-256. Fits the column of that hash."""
    if url_sha256.startswith(URL_PREFIX):
        return url_sha256
    made = hmac.new(_tag_key(), b"url:" + url_sha256.encode("ascii"), hashlib.sha256).hexdigest()
    return URL_PREFIX + made[: 64 - len(URL_PREFIX)]


def _tag_addresses(engine: Engine, batch: int) -> int:
    """Turn the plain address hashes stored before into keyed ones. Returns how many."""
    from core.db import models as db

    art, ev, link, alert = db.Artifact, db.Evidence, db.ExtractedUrl, db.RetroAlert
    page = art.kind == "URL"
    todo: list[tuple[Any, Any, Any]] = [
        (art, art.sha256, select(art.id, art.sha256).where(page)),
        (link, link.url_sha256, select(link.id, link.url_sha256)),
        (ev, ev.sha256,  # of a file or a message: evidence with another hash than its own
         select(ev.id, ev.sha256).join(art, art.id == ev.artifact_id)
         .where(ev.sha256.is_not(None), or_(page, ev.sha256 != art.sha256))),
        (alert, alert.ref, select(alert.id, alert.ref).where(alert.ref.startswith("sha256:"))),
    ]  # fmt: skip
    done = 0
    for model, column, plain in todo:
        while True:
            with engine.begin() as c:
                rows = c.execute(plain.where(~column.startswith(URL_PREFIX)).limit(batch)).all()
                for row_id, value in rows:
                    new = {column.key: url_tag(value.removeprefix("sha256:"))}
                    if model is art:
                        new["ref"] = new["sha256"]
                    if model is alert:
                        new["ref"] = "url:" + new["ref"]
                        feed = select(alert.feed).where(alert.id == row_id).scalar_subquery()
                        twin = select(alert.id).where(alert.ref == new["ref"], alert.feed == feed)
                        if c.scalar(twin) is not None:  # raised again since: one of them is enough
                            c.execute(delete(alert).where(alert.id == row_id))
                            continue
                    c.execute(update(model).where(model.id == row_id).values(**new))
            done += len(rows)
            if len(rows) < batch:
                break
    return done


def seal_existing(engine: Engine, batch: int = 500) -> int:
    """Seal what was stored in plain text before (idempotent). Returns how many values it sealed.
    Not with a key that is gone after this run: a hash replaced with it could never be found."""
    from core.db import models as db

    _tag_key()
    if not _dpapi() or not _kept:
        return 0
    done = _tag_addresses(engine, batch)
    plain_columns: list[tuple[Any, Any]] = [
        (db.Artifact, db.Artifact.host), (db.Detection, db.Detection.description),
        (db.Evidence, db.Evidence.summary), (db.Verdict, db.Verdict.explanation),
    ]  # fmt: skip
    for model, column in plain_columns:
        while True:
            with engine.begin() as c:
                rows = c.execute(
                    select(model.id, column)
                    .where(column.is_not(None), ~column.startswith(PREFIX))
                    .limit(batch)
                ).all()
                for row_id, value in rows:
                    values = {column.key: seal(value)}
                    if model is db.Artifact:
                        values["host_tag"] = tag(value)
                    c.execute(update(model).where(model.id == row_id).values(**values))
            done += len(rows)
            if len(rows) < batch:
                break
    while True:  # domains: the plain name becomes its keyed hash, the name itself is kept sealed
        with engine.begin() as c:
            domain_rows = c.execute(
                select(db.Domain.id, db.Domain.name, db.Domain.registered_domain)
                .where(db.Domain.sealed_name.is_(None))
                .limit(batch)
            ).all()
            for row_id, name, registered in domain_rows:
                tagged = tag(name)
                twin = c.scalar(select(db.Domain.id).where(db.Domain.name == tagged))
                if (
                    twin is not None
                ):  # written again since the upgrade: keep that row, merge into it
                    c.execute(
                        update(db.ExtractedUrl)
                        .where(db.ExtractedUrl.domain_id == row_id)
                        .values(domain_id=twin)
                    )
                    c.execute(delete(db.Domain).where(db.Domain.id == row_id))
                    continue
                c.execute(
                    update(db.Domain).where(db.Domain.id == row_id).values(
                        name=tagged, sealed_name=seal(name), registered_domain=tag(registered),
                    )
                )  # fmt: skip
        done += len(domain_rows)
        if len(domain_rows) < batch:
            break
    return done


def main(argv: list[str] | None = None) -> int:
    import argparse

    from sqlalchemy import create_engine

    from core.config import Settings

    ap = argparse.ArgumentParser(
        prog="python -m core.db.hosts", description=__doc__.split("\n\n")[0]
    )
    ap.add_argument("command", choices=["seal-existing"])
    ap.parse_args(argv)
    settings = Settings()
    if settings.database_url is None:
        print("no database configured (LYNCEUS_DATABASE_URL)")
        return 2
    configure(settings.data_dir)
    engine = create_engine(settings.database_url.get_secret_value(), hide_parameters=True)
    print(f"sealed {seal_existing(engine)} stored value(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

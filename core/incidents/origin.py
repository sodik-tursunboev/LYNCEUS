"""What storage already knows about a site, read by its keyed host tag (ADR-007, DA5 phase 3).

`stored_origin(engine)` is what the file engine takes as `origin_lookup`: what the newest check
of each address on the host said, the gravest first, so what the page, the lists or the sandbox said
about a site is not lost when a file comes from it. Another address never clears one that was
flagged: the next page of a phishing site is stored too, usually as UNKNOWN, before the download
starts. A newer check of the flagged address itself does, and so do 30 days. It only reads. The
site's name is never revealed or stored: the lookup is by the host's keyed hash, and the answer is a
state and rule ids.

A popular site (the Tranco top list) is skipped: its stored verdicts belong to one page on it (one
bad document on a big platform), not to the site, and a download from it must not inherit them.
"""

from datetime import timedelta

from sqlalchemy import Engine, case, exists, select
from sqlalchemy.orm import aliased

from core.contracts import ArtifactKind, VerdictState
from core.db import hosts
from core.db import models as db
from core.files.engine import OriginLookup, StoredVerdict
from core.urls import popular
from core.urls.parse import ParsedUrl, parse_url

WINDOW = timedelta(days=30)  # a flag older than this, against the host's newest check, is not used
_FLAGGED = (VerdictState.MALICIOUS.value, VerdictState.SUSPICIOUS.value)


def popular_host(host: str | None) -> bool:
    """True when the host's registered domain is on the popular list (not for an unreadable one)."""
    if not host or host == hosts.UNREADABLE:
        return False
    parsed = parse_url(f"https://{host}/")
    return isinstance(parsed, ParsedUrl) and popular.is_popular(parsed.registered_domain)


def stored_origin(engine: Engine) -> OriginLookup:
    """A lookup of what is stored about a host, for `analyze_file` (see the module note)."""
    later_verdict, later_artifact = aliased(db.Verdict), aliased(db.Artifact)
    checked_again = exists(
        select(later_verdict.id)
        .join(later_artifact, later_artifact.id == later_verdict.artifact_id)
        .where(
            later_artifact.sha256 == db.Artifact.sha256,
            later_artifact.kind == ArtifactKind.URL.value,
            later_verdict.created_at > db.Verdict.created_at,
        )
    )

    def lookup(host: str) -> StoredVerdict | None:
        tag = hosts.tag(host)
        if tag is None or popular_host(host):
            return None
        checks = (
            select(db.Verdict.id, db.Verdict.state, db.Verdict.created_at)
            .join(db.Artifact, db.Artifact.id == db.Verdict.artifact_id)
            .where(db.Artifact.host_tag == tag, db.Artifact.kind == ArtifactKind.URL.value)
            .limit(1)
        )
        newest_first = (db.Verdict.created_at.desc(), db.Verdict.id)
        with engine.connect() as c:
            latest = c.execute(checks.order_by(*newest_first)).first()
            if latest is None:
                return None
            standing = c.execute(
                checks.where(
                    db.Verdict.state.in_(_FLAGGED),
                    db.Verdict.created_at >= latest.created_at - WINDOW,
                    ~checked_again,
                ).order_by(
                    case((db.Verdict.state == VerdictState.MALICIOUS.value, 0), else_=1),
                    *newest_first,
                )
            ).first()
            latest = standing or latest
            rules = c.scalars(
                select(db.Detection.rule_id).where(db.Detection.verdict_id == latest.id).distinct()
            ).all()
        return StoredVerdict(state=latest.state, rules=tuple(sorted(rules)))

    return lookup

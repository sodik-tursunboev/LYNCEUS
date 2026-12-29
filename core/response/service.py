"""Storage for responses (M6). Every state change and its audit row are written in one transaction,
compare-and-set on the old state, so two callers cannot both win and an action is never unaudited.
No path or file name is stored here: only ids, hashes, states and reason codes."""

import hashlib
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from sqlalchemy import Engine, and_, delete, func, insert, or_, select, update
from sqlalchemy.engine import Row

from core.db import hosts
from core.db import models as db
from core.response.machine import Event, step

_REASON = re.compile(r"^[a-z0-9_]{1,64}$")
_MAIL_REF = re.compile(r"^[A-Za-z0-9_=+\-]{1,512}$")  # what a Gmail or Graph message id looks like
MAIL_PROVIDERS = ("gmail", "outlook")


class _Keep:
    """ "Leave the stored mail reference as it is" (None would mean "clear it")."""


KEEP = _Keep()
_FINISHED = {Event.APPLIED, Event.FAILED, Event.RESTORED}
_AUDIT = {
    Event.APPROVE: "action.approve", Event.DISMISS: "action.dismiss",
    Event.RESTORE: "action.restore",
    Event.APPLIED: "action.applied", Event.FAILED: "action.failed",
    Event.RESTORED: "action.restored", Event.RESTORE_FAILED: "action.restore_failed",
}  # fmt: skip


class Transition(NamedTuple):
    found: bool
    legal: bool
    changed: bool
    state: str | None


def _known(actor: str) -> str:
    """Only the real actors reach the audit log; anything else is recorded as the user."""
    return actor if actor in ("user", "policy", "agent", "core") else "user"


def _now() -> datetime:
    return datetime.now(UTC)


def _active(sha256: str, now: datetime) -> Any:
    return and_(
        db.Allow.sha256 == sha256, or_(db.Allow.expires_at.is_(None), db.Allow.expires_at > now)
    )


def allow_listed(engine: Engine, sha256: str) -> bool:
    with engine.connect() as c:
        return c.scalar(select(func.count()).where(_active(sha256, _now()))) == 1


def create_pending(
    engine: Engine, verdict_id: uuid.UUID, file_ref: str, sha256: str
) -> uuid.UUID | None:
    """One action per file instance. None when the exact file is allow-listed; the existing id
    when this file already has an action (the agent may send the same file twice)."""
    with engine.begin() as c:
        have = c.scalar(select(db.Action.id).where(db.Action.file_ref == file_ref))
        if have is not None:
            return have
        if c.scalar(select(func.count()).where(_active(sha256, _now()))) == 1:
            return None
        new = uuid.uuid4()
        c.execute(
            insert(db.Action).values(
                id=new, verdict_id=verdict_id, kind="FILE_QUARANTINE", state="PENDING",
                file_ref=file_ref, sha256=sha256,
            )
        )  # fmt: skip
        c.execute(
            insert(db.AuditLog).values(
                actor="policy", action="action.create", target_type="action", target_id=new,
                detail={"sha12": sha256[:12], "to": "PENDING"},
            )
        )  # fmt: skip
        return new


def transition(
    engine: Engine,
    action_id: uuid.UUID,
    event: Event,
    actor: str,
    reason: str | None = None,
    mail_ref: str | None | _Keep = KEEP,
) -> Transition:
    """Move one action along the state machine. For email, `mail_ref` sets (a string) or clears
    (None) the stored message id in the same commit that records the outcome; a restore always
    clears it."""
    actor = _known(actor)
    if reason is not None and not _REASON.match(reason):
        reason = "invalid_reason"
    for _ in range(3):
        with engine.begin() as c:
            row = c.execute(
                select(db.Action.state, db.Action.sha256, db.Action.provider).where(
                    db.Action.id == action_id
                )
            ).one_or_none()
            if row is None:
                return Transition(False, False, False, None)
            s = step(row.state, event)
            if not s.legal or not s.changed:
                return Transition(True, s.legal, False, row.state)
            now = _now()
            if actor == "policy" and (
                row.state != "PENDING"
                or c.scalar(select(func.count()).where(_active(row.sha256, now)))
            ):
                # auto mode answers a waiting proposal, nothing else: the agent's list is a moment
                # old, and what you dismissed or allow-listed in that moment stays that way
                return Transition(True, False, False, row.state)
            values: dict[str, Any] = {"state": s.new_state}
            if event in (Event.APPROVE, Event.DISMISS):
                values |= {
                    "decided_by": actor if actor in ("user", "policy") else "user",
                    "decided_at": now,
                }
            if event in _FINISHED:
                values["finished_at"] = now
            if event in (Event.FAILED, Event.RESTORE_FAILED):
                values["reason"] = reason
            elif event in (Event.APPROVE, Event.APPLIED, Event.RESTORED):
                values["reason"] = None
            if event is Event.RESTORED:
                values["mail_ref"] = None  # no longer needed: the message is back where it was
            elif not isinstance(mail_ref, _Keep):
                values["mail_ref"] = mail_ref
            done = c.execute(
                update(db.Action)
                .where(db.Action.id == action_id, db.Action.state == row.state)
                .values(**values)
            )
            if done.rowcount != 1:
                continue  # someone else moved it first: look again
            detail: dict[str, Any] = {
                "sha12": row.sha256[:12], "from": row.state, "to": s.new_state, "reason": reason,
            }  # fmt: skip
            if row.provider is not None:
                detail["provider"] = row.provider  # never the message id
            c.execute(
                insert(db.AuditLog).values(
                    actor=actor,
                    action=_AUDIT[event],
                    target_type="action",
                    target_id=action_id,
                    detail=detail,
                )
            )
            return Transition(True, True, True, s.new_state)
    raise RuntimeError("the action kept changing under us")


def _action_dict(r: Row[Any]) -> dict[str, Any]:
    return {
        "id": r.id, "verdict_id": r.verdict_id, "kind": r.kind, "state": r.state,
        "provider": r.provider,  # the message id (mail_ref) is deliberately not part of this
        "file_ref": r.file_ref, "sha256": r.sha256, "decided_by": r.decided_by,
        "reason": r.reason, "created_at": r.created_at,
        "decided_at": r.decided_at, "finished_at": r.finished_at,
        "verdict_state": r.verdict_state, "risk_score": r.risk_score,
    }  # fmt: skip


def _action_query() -> Any:
    return (
        select(db.Action, db.Verdict.state.label("verdict_state"), db.Verdict.risk_score)
        .join(db.Verdict, db.Verdict.id == db.Action.verdict_id)
        .order_by(db.Action.created_at.desc())
    )


def get_action(engine: Engine, action_id: uuid.UUID) -> dict[str, Any] | None:
    with engine.connect() as c:
        row = c.execute(_action_query().where(db.Action.id == action_id)).one_or_none()
    return _action_dict(row) if row else None


def list_actions(
    engine: Engine, states: list[str] | None, limit: int, kind: str | None = None
) -> list[dict[str, Any]]:
    q = _action_query().limit(limit)
    if states:
        q = q.where(db.Action.state.in_(states))
    if kind:
        q = q.where(db.Action.kind == kind)
    with engine.connect() as c:
        return [_action_dict(r) for r in c.execute(q)]


def action_kind(engine: Engine, action_id: uuid.UUID) -> str | None:
    with engine.connect() as c:
        return c.scalar(select(db.Action.kind).where(db.Action.id == action_id))


def create_pending_mail(
    engine: Engine, verdict_id: uuid.UUID, provider: str, mail_ref: str
) -> uuid.UUID:
    """A proposal to move one flagged message out of the inbox. One action per message: asking again
    returns the same one. `mail_ref` is the provider's message id, kept only on this row."""
    if provider not in MAIL_PROVIDERS or not _MAIL_REF.match(mail_ref):
        raise ValueError("not a mail provider or message id")
    key = hashlib.sha256(f"{provider}:{mail_ref}".encode()).hexdigest()
    with engine.begin() as c:
        have = c.scalar(select(db.Action.id).where(db.Action.file_ref == key[:32]))
        if have is not None:
            return have
        new = uuid.uuid4()
        c.execute(
            insert(db.Action).values(
                id=new, verdict_id=verdict_id, kind="MAIL_QUARANTINE", state="PENDING",
                file_ref=key[:32], sha256=key, provider=provider, mail_ref=mail_ref,
            )
        )  # fmt: skip
        c.execute(
            insert(db.AuditLog).values(
                actor="policy", action="action.create", target_type="action", target_id=new,
                detail={"sha12": key[:12], "to": "PENDING", "provider": provider},
            )
        )  # fmt: skip
        return new


class MailWork(NamedTuple):
    id: uuid.UUID
    state: str  # APPROVED (move it out) or RESTORE_REQUESTED (move it back)
    provider: str
    mail_ref: str | None


def mail_work(engine: Engine, limit: int = 50) -> list[MailWork]:
    """Email actions waiting for the core: what you approved, and what you asked to restore."""
    with engine.connect() as c:
        rows = c.execute(
            select(db.Action.id, db.Action.state, db.Action.provider, db.Action.mail_ref)
            .where(
                db.Action.kind == "MAIL_QUARANTINE",
                db.Action.state.in_(["APPROVED", "RESTORE_REQUESTED"]),
            )
            .order_by(db.Action.created_at)
            .limit(limit)
        )
        return [MailWork(r.id, r.state, r.provider, r.mail_ref) for r in rows]


def allow_add(engine: Engine, sha256: str, actor: str, days: int | None) -> datetime | None:
    actor = _known(actor)
    expires = _now() + timedelta(days=days) if days else None
    with engine.begin() as c:
        have = c.scalar(select(db.Allow.id).where(db.Allow.sha256 == sha256))
        if have is None:
            c.execute(
                insert(db.Allow).values(
                    id=uuid.uuid4(), sha256=sha256, created_by=actor, expires_at=expires
                )
            )
        else:
            c.execute(update(db.Allow).where(db.Allow.id == have).values(expires_at=expires))
        c.execute(
            insert(db.AuditLog).values(
                actor=actor, action="allowlist.add", target_type="file",
                detail={"sha12": sha256[:12], "days": days},
            )
        )  # fmt: skip
    return expires


def give_feedback(engine: Engine, verdict_id: uuid.UUID, label: str) -> bool:
    """The person's answer about one verdict (H1 B3): the latest replaces any earlier one, and the
    answer is audited in the same transaction. False if there is no such verdict."""
    with engine.begin() as c:
        if c.scalar(select(db.Verdict.id).where(db.Verdict.id == verdict_id)) is None:
            return False
        c.execute(delete(db.Feedback).where(db.Feedback.verdict_id == verdict_id))
        c.execute(insert(db.Feedback).values(verdict_id=verdict_id, label=label, given_by="user"))
        c.execute(
            insert(db.AuditLog).values(
                actor="user", action=f"feedback.{label}", target_type="verdict",
                target_id=verdict_id, detail={"label": label},
            )
        )  # fmt: skip
    return True


def latest_verdict_for_url(engine: Engine, url_sha256: str) -> uuid.UUID | None:
    """The newest verdict on this exact URL (by its hash: no URL text is stored)."""
    with engine.connect() as c:
        return c.scalar(
            select(db.Verdict.id)
            .join(db.Artifact, db.Artifact.id == db.Verdict.artifact_id)
            .where(db.Artifact.sha256 == hosts.url_tag(url_sha256))
            .order_by(db.Verdict.created_at.desc())
            .limit(1)
        )


def rule_feedback(engine: Engine) -> list[dict[str, Any]]:
    """Per rule: on how many verdicts the person said false alarm, and on how many correct."""
    with engine.connect() as c:
        rows = c.execute(
            select(
                db.Detection.rule_id,
                db.Feedback.label,
                func.count(func.distinct(db.Feedback.verdict_id)),
            )  # fmt: skip
            .join(db.Feedback, db.Feedback.verdict_id == db.Detection.verdict_id)
            .group_by(db.Detection.rule_id, db.Feedback.label)
        ).all()
    counts: dict[str, dict[str, Any]] = {}
    for rule_id, label, n in rows:
        entry = counts.setdefault(
            rule_id, {"rule_id": rule_id, "false_alarm": 0, "correct": 0, "missed": 0}
        )
        entry[label] = int(n)
    return sorted(counts.values(), key=lambda e: (-e["false_alarm"], e["rule_id"]))


def allow_remove(engine: Engine, sha256: str, actor: str) -> bool:
    actor = _known(actor)
    with engine.begin() as c:
        gone = c.execute(delete(db.Allow).where(db.Allow.sha256 == sha256)).rowcount
        if gone:
            c.execute(
                insert(db.AuditLog).values(
                    actor=actor, action="allowlist.remove", target_type="file",
                    detail={"sha12": sha256[:12]},
                )
            )  # fmt: skip
    return bool(gone)


def allow_list(engine: Engine) -> list[dict[str, Any]]:
    now = _now()
    with engine.connect() as c:
        rows = c.execute(
            select(db.Allow).where(or_(db.Allow.expires_at.is_(None), db.Allow.expires_at > now))
            .order_by(db.Allow.created_at.desc())
        )  # fmt: skip
        return [
            {"sha256": r.sha256, "created_by": r.created_by, "created_at": r.created_at,
             "expires_at": r.expires_at}
            for r in rows
        ]  # fmt: skip


def list_events(
    engine: Engine, state: str | None, limit: int, verdict_id: uuid.UUID | None = None
) -> list[dict[str, Any]]:
    q = (
        select(
            db.Verdict.id, db.Verdict.state, db.Verdict.risk_score, db.Verdict.created_at,
            db.Verdict.recommended_response, db.Verdict.applied_response, db.Verdict.explanation,
            db.Artifact.kind, db.Artifact.host, db.Event.source,
        )
        .join(db.Artifact, db.Artifact.id == db.Verdict.artifact_id)
        .join(db.Event, db.Event.id == db.Artifact.event_id)
        .order_by(db.Verdict.created_at.desc())
        .limit(limit)
    )  # fmt: skip
    if state:
        q = q.where(db.Verdict.state == state)
    if verdict_id is not None:
        q = q.where(db.Verdict.id == verdict_id)
    with engine.connect() as c:
        rows = list(c.execute(q))
        ids = [r.id for r in rows]
        rules: dict[uuid.UUID, list[str]] = {}
        actions: dict[uuid.UUID, tuple[uuid.UUID, str]] = {}
        if ids:
            for d in c.execute(
                select(db.Detection.verdict_id, db.Detection.rule_id).where(
                    db.Detection.verdict_id.in_(ids)
                )
            ):
                rules.setdefault(d.verdict_id, []).append(d.rule_id)
            for a in c.execute(
                select(db.Action.verdict_id, db.Action.id, db.Action.state).where(
                    db.Action.verdict_id.in_(ids)
                )
            ):
                actions[a.verdict_id] = (a.id, a.state)
    return [
        {
            "id": r.id, "kind": r.kind, "host": hosts.reveal(r.host), "source": r.source,
            "state": r.state,
            "risk_score": r.risk_score, "created_at": r.created_at,
            "recommended": r.recommended_response, "applied": r.applied_response,
            "explanation": hosts.reveal(r.explanation), "rules": sorted(set(rules.get(r.id, []))),
            "action_id": actions[r.id][0] if r.id in actions else None,
            "action_state": actions[r.id][1] if r.id in actions else None,
        }
        for r in rows
    ]  # fmt: skip


def event_detail(engine: Engine, verdict_id: uuid.UUID) -> dict[str, Any] | None:
    found = list_events(engine, None, 1, verdict_id)
    if not found:
        return None
    with engine.connect() as c:
        signals = [
            {"rule_id": s.rule_id, "category": s.category, "weight": s.weight,
             "description": hosts.reveal(s.description), "attack": s.attack}
            for s in c.execute(select(db.Detection).where(db.Detection.verdict_id == verdict_id))
        ]  # fmt: skip
        evidence = [
            {"kind": e.kind, "summary": hosts.reveal(e.summary), "sha256": e.sha256}
            for e in c.execute(select(db.Evidence).where(db.Evidence.verdict_id == verdict_id))
        ]  # fmt: skip
        providers = [
            {"provider": p.provider, "status": p.status, "state": p.state,
             "queried_at": p.queried_at, "provenance": p.provenance}
            for p in c.execute(
                select(db.ProviderResult)
                .join(db.Verdict, db.Verdict.artifact_id == db.ProviderResult.artifact_id)
                .where(db.Verdict.id == verdict_id)
            )
        ]  # fmt: skip
        feedback = c.scalar(select(db.Feedback.label).where(db.Feedback.verdict_id == verdict_id))
    return found[0] | {"signals": signals, "evidence": evidence, "providers": providers,
                       "feedback": feedback}  # fmt: skip


def list_audit(engine: Engine, limit: int) -> list[dict[str, Any]]:
    with engine.connect() as c:
        return [
            {"id": r.id, "at": r.at, "actor": r.actor, "action": r.action,
             "target_type": r.target_type,
             "target_id": r.target_id, "detail": r.detail}
            for r in c.execute(select(db.AuditLog).order_by(db.AuditLog.at.desc()).limit(limit))
        ]  # fmt: skip

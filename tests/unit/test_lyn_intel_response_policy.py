"""Auto mode answers a proposal that is waiting. It never overturns what a person decided."""

from pathlib import Path

import pytest
from mailhelp import in_process_file
from sqlalchemy import select

from core.db import models as db
from core.files import engine as file_engine
from tests.unit.test_response import AUTH, World


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    monkeypatch.setattr(file_engine, "run_inspect_bytes", in_process_file)
    return World(tmp_path)


def state(world: World) -> tuple[str, str | None]:
    with world.engine.connect() as c:
        row = c.execute(select(db.Action.state, db.Action.decided_by)).one()
    return row.state, row.decided_by


def test_auto_mode_cannot_approve_what_you_just_dismissed(world: World) -> None:
    a = world.pending()  # the agent has read this as PENDING and is about to approve it
    assert world.act(a, "dismiss").status_code == 200
    late = world.act(a, "approve", actor="policy")
    assert late.status_code == 409
    assert state(world) == ("DISMISSED", "user")
    with world.engine.connect() as c:
        actions = list(c.scalars(select(db.AuditLog.action)))
    assert "action.approve" not in actions
    assert world.act(a, "approve").status_code == 200  # you may still change your own mind


def test_auto_mode_still_approves_a_waiting_file_and_may_repeat_itself(world: World) -> None:
    a = world.pending()
    first, again = (world.act(a, "approve", actor="policy") for _ in range(2))
    assert (first.status_code, first.json()["changed"]) == (200, True)
    assert (again.status_code, again.json()["changed"]) == (200, False)
    assert state(world) == ("APPROVED", "policy")


def test_a_failed_move_is_tried_again_only_by_you(world: World) -> None:
    a = world.pending()
    world.act(a, "approve", actor="policy")
    assert world.result(a, "failed", "locked").status_code == 200
    assert world.act(a, "approve", actor="policy").status_code == 409
    assert world.act(a, "approve").json()["state"] == "APPROVED"


def test_auto_mode_leaves_a_file_you_allow_listed_while_it_was_waiting(world: World) -> None:
    a = world.pending()
    with world.engine.connect() as c:
        sha256 = c.scalar(select(db.Action.sha256))
    allowed = world.client.post("/v1/allowlist", json={"sha256": sha256}, headers=AUTH)
    assert allowed.status_code == 200
    assert world.act(a, "approve", actor="policy").status_code == 409
    assert state(world) == ("PENDING", None)
    assert world.act(a, "approve").status_code == 200  # your own click still counts

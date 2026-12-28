"""A site that was caught stays caught for the download that follows. Every page the browser opens
is stored, so the next page of a phishing site (UNKNOWN by its bare address) always came between the
flagged page and the file, and used to clear the site."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine

from core.contracts import VerdictState
from core.db import models as db
from core.files.engine import OriginLookup
from core.incidents import stored_origin
from eval.incidents import Seeder

U, S, M = VerdictState.UNKNOWN, VerdictState.SUSPICIOUS, VerdictState.MALICIOUS
T0 = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)
HOST = "files.caught.test"
PAGE = (("page.password_form", 0.9),)


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


@pytest.fixture
def world(tmp_path: Path) -> tuple[Seeder, OriginLookup]:
    engine = create_engine(f"sqlite:///{tmp_path / 'l.db'}")
    db.Base.metadata.create_all(engine)
    return Seeder(engine), stored_origin(engine)


def state(lookup: OriginLookup) -> VerdictState | None:
    found = lookup(HOST)
    return found.state if found else None


def test_the_next_page_of_a_caught_site_does_not_clear_it(
    world: tuple[Seeder, OriginLookup],
) -> None:
    s, lookup = world
    s.click(at(0), f"https://{HOST}/login", M, PAGE)
    for i in range(30):  # as many as the site likes
        s.click(at(1 + i), f"https://{HOST}/step{i}", U)
    assert state(lookup) is M and lookup(HOST).rules == ("page.password_form",)  # type: ignore[union-attr]


def test_the_gravest_standing_flag_is_the_one_named(world: tuple[Seeder, OriginLookup]) -> None:
    s, lookup = world
    s.click(at(0), f"https://{HOST}/login", M, PAGE)
    s.click(at(1), f"https://{HOST}/other", S)
    assert state(lookup) is M


def test_a_newer_check_of_the_same_address_replaces_the_older(
    world: tuple[Seeder, OriginLookup],
) -> None:
    s, lookup = world
    s.click(at(0), f"https://{HOST}/login", M, PAGE)
    s.click(at(5), f"https://{HOST}/login", U)
    assert state(lookup) is U
    s.click(at(6), f"https://{HOST}/login", S)
    assert state(lookup) is S


def test_an_old_flag_ends(world: tuple[Seeder, OriginLookup]) -> None:
    s, lookup = world
    s.click(at(0), f"https://{HOST}/login", M, PAGE)
    s.click(at(60 * 24 * 29), f"https://{HOST}/a", U)
    assert state(lookup) is M
    s.click(at(60 * 24 * 31), f"https://{HOST}/a", U)
    assert state(lookup) is U

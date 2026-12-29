"""Keeping the lists fresh must not cost anything else (deep review of core/intel): reading a large
list does not stop the core, one feed's trouble stays its own, and a wrong clock heals."""

import asyncio
import dataclasses
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from core.intel import feeds, refresh
from core.intel.base import ProviderUnavailable, Query
from core.intel.feeds import FEEDS, FeedMeta, FeedStore, ListFeed, SyncOutcome, feed_status, sync
from core.intel.http import make_client

NOW = datetime(2026, 11, 5, 12, 0, tzinfo=UTC)
SPEC = FEEDS["openphish"]


def client(body: bytes = b"https://listed.test/a\n") -> httpx.AsyncClient:
    return make_client(httpx.MockTransport(lambda _: httpx.Response(200, content=body)))


def stored(tmp_path: Path, fetched_at: datetime) -> FeedStore:
    store = FeedStore(tmp_path)
    store.write("openphish", {"a" * 64}, {"old.test"}, FeedMeta(fetched_at, 1, "x", "b" * 64))
    return store


def test_the_core_answers_while_a_large_list_is_read(tmp_path: Path) -> None:
    def slow(data: bytes) -> Iterator[str]:  # a list of 60,000 entries takes about three seconds
        time.sleep(0.5)
        yield from data.decode().split()

    async def go() -> tuple[SyncOutcome, float]:
        gaps: list[float] = []

        async def beat() -> None:
            last = time.perf_counter()
            while True:
                await asyncio.sleep(0.01)
                now = time.perf_counter()
                gaps.append(now - last)
                last = now

        task = asyncio.create_task(beat())
        await asyncio.sleep(0.03)
        spec = dataclasses.replace(SPEC, parse=slow)
        out = await sync(spec, FeedStore(tmp_path), client(), now=NOW)
        await asyncio.sleep(0.03)
        task.cancel()
        return out, max(gaps)

    out, longest = asyncio.run(go())
    assert (out.status, out.entries) == ("updated", 1)
    assert longest < 0.4


def test_one_list_that_cannot_be_stored_does_not_stop_the_others(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    asked: list[str] = []

    async def fake(spec: Any, *args: Any, **kw: Any) -> SyncOutcome:
        asked.append(spec.name)
        if spec.name == "openphish":
            raise PermissionError("the disk is full, or another program has the file open")
        return SyncOutcome(spec.name, "updated", 1, "ok")

    monkeypatch.setattr(refresh, "sync", fake)

    async def go() -> None:
        names = ["openphish", "phishtank"]
        task = asyncio.create_task(
            refresh.keep_fresh(FeedStore(tmp_path), names, {}, check_every=0.02, retry_after=60)
        )
        await asyncio.sleep(0.15)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(go())
    assert asked.count("phishtank") >= 2  # still updated, every round
    assert asked.count("openphish") >= 2  # and the broken one is tried again


def test_a_server_that_drips_is_given_up_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(feeds, "DOWNLOAD_SECONDS", 0.2, raising=False)

    async def drip() -> Any:
        for _ in range(100):  # every read succeeds quickly, so no read limit is ever reached
            await asyncio.sleep(0.02)
            yield b"https://listed.test/a\n"

    slow = make_client(httpx.MockTransport(lambda _: httpx.Response(200, content=drip())))
    out = asyncio.run(sync(SPEC, FeedStore(tmp_path), slow, now=NOW))
    assert (out.status, out.detail) == ("error", "timeout")


def test_a_list_dated_in_the_future_is_neither_trusted_nor_kept_from_updating(
    tmp_path: Path,
) -> None:
    store = stored(tmp_path, NOW + timedelta(days=400))  # the clock was wrong when it was saved
    assert feed_status(store, ["openphish"], NOW)[0]["stale"]
    with pytest.raises(ProviderUnavailable, match="future"):
        asyncio.run(ListFeed(SPEC, store, lambda: NOW).lookup(Query(host="old.test")))
    assert asyncio.run(sync(SPEC, store, client(), now=NOW)).status == "updated"


def test_a_small_clock_correction_changes_nothing(tmp_path: Path) -> None:
    store = stored(tmp_path, NOW + timedelta(minutes=5))
    assert not feed_status(store, ["openphish"], NOW)[0]["stale"]
    assert asyncio.run(ListFeed(SPEC, store, lambda: NOW).lookup(Query(host="other.test")))
    assert asyncio.run(sync(SPEC, store, client(), now=NOW)).status == "fresh"

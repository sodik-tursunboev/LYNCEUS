"""Keeping the lists fresh must not cost anything else (deep review of core/intel): reading a large
list does not stop the core, one feed's trouble stays its own, and a wrong clock heals."""

import asyncio
import dataclasses
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx

from core.intel.feeds import FEEDS, FeedMeta, FeedStore, SyncOutcome, sync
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

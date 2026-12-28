"""The size limit holds for what a reply unpacks to, also when it is packed more than once."""

import asyncio
import gzip
import tracemalloc
from collections.abc import AsyncIterator

import httpx
import pytest

from core.intel.http import FetchError, fetch, make_client


def get(body: bytes, encoding: str, max_bytes: int = 1024) -> bytes:
    headers = {"Content-Encoding": encoding}

    async def sent() -> AsyncIterator[bytes]:  # as from a socket: unpacked only by the reader
        yield body

    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=sent(), headers=headers))

    async def go() -> bytes:
        async with make_client(transport) as client:
            got = await fetch(client, "GET", "https://feed.test/x", max_bytes=max_bytes)
            return got.body

    return asyncio.run(go())


def test_a_reply_packed_twice_is_refused_before_it_is_unpacked() -> None:
    bomb = gzip.compress(gzip.compress(b"\0" * (64 * 1024 * 1024), 9), 9)
    assert len(bomb) < 1024
    tracemalloc.start()
    try:
        with pytest.raises(FetchError, match="encoding"):
            get(bomb, "gzip, gzip")
        assert tracemalloc.get_traced_memory()[1] < 4 * 1024 * 1024
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("encoding", ["gzip", "GZIP", "identity"])
def test_an_ordinary_reply_is_read(encoding: str) -> None:
    body = b"listed" if encoding == "identity" else gzip.compress(b"listed")
    assert get(body, encoding) == b"listed"

"""The redirect resolver, second review: hops written to crash it, to send it somewhere a browser
would not go, or to keep it busy. The socket tests use a loopback server started here; the address
guard is replaced only so that the resolver can reach that server."""

import asyncio
import contextlib
import socket
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from core.urls import safe_fetch
from core.urls.parse import ParsedUrl, UrlFlag, parse_url
from core.urls.safe_fetch import Chain, Limits, Outcome, Reply, Target, follow

PUBLIC = "93.184.216.34"


def walk(location: str) -> tuple[Chain, list[Target]]:
    """One hop from a.test to `location`, with fake DNS and a fake server."""
    seen: list[Target] = []

    async def resolve(_: str) -> list[str]:
        return [PUBLIC]

    async def connect(t: Target) -> Reply:
        seen.append(t)
        return Reply(302, location) if len(seen) == 1 else Reply(200, None)

    chain = asyncio.run(follow("https://a.test/", enabled=True, resolve=resolve, connect=connect))
    return chain, seen


@pytest.mark.parametrize("host", ["a" * 64 + ".test", "a..b.test"])
def test_a_name_dns_cannot_carry_ends_the_chain_instead_of_raising(host: str) -> None:
    async def resolve(name: str) -> list[str]:
        name.encode("idna")  # what socket.getaddrinfo does first; it raises UnicodeError here
        return [PUBLIC]

    chain = asyncio.run(follow(f"http://{host}/", enabled=True, resolve=resolve))
    assert chain.outcome is Outcome.FAILED


def test_a_hop_is_fetched_as_the_server_wrote_it() -> None:
    chain, seen = walk("/next(dot)php?x=a[.]b")
    assert seen[1].path_query == "/next(dot)php?x=a[.]b"  # not /next.php, a page browsers never get
    assert chain.final_url == "https://a.test/next(dot)php?x=a[.]b"


def test_only_a_persons_input_is_refanged() -> None:
    raw = "https://a.test/x(.)y"
    typed, served = parse_url(raw), parse_url(raw, defanged=False)
    assert isinstance(typed, ParsedUrl) and isinstance(served, ParsedUrl)
    assert typed.has(UrlFlag.REFANGED) and not served.has(UrlFlag.REFANGED)
    assert served.path == "/x(.)y"


def test_port_zero_is_refused_not_read_as_the_default() -> None:
    chain, seen = walk("http://b.test:0/")
    assert chain.outcome is Outcome.BLOCKED and len(seen) == 1


@pytest.mark.parametrize(
    "location",
    ["http:/127.0.0.1/", "http:127.0.0.1", "///127.0.0.1/", "/\\127.0.0.1/", "\t//127.0.0.1",
     "http://127\u30020\u30020\u30021/", "http://\u2460\u2461\u2466.0.0.1/", "http://0/",
     "http://127.0.0.1./", "http://[::ffff:0:127.0.0.1]/", "http://[2002:7f00:1::]/",
     "http://\u24dbocalhost/", "http://8.8.8.8@127.0.0.1/", "http://b.test:65616/",
     "http://[fe80::1%25eth0]/", "http://127.0.0.1%2F.test/"],
)  # fmt: skip
def test_no_spelling_of_a_local_address_is_connected_to(location: str) -> None:
    chain, seen = walk(location)
    assert chain.outcome in (Outcome.BLOCKED, Outcome.INVALID)
    assert [t.host for t in seen] == ["a.test"]


# ---- a real socket: the limits hold against a hostile server ------------------------------------


@contextlib.contextmanager
def server(answer: Callable[[socket.socket], object]) -> Iterator[tuple[int, list[bytes]]]:
    requests: list[bytes] = []
    listener = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        with contextlib.suppress(OSError):
            while True:
                connection, _ = listener.accept()
                with connection, contextlib.suppress(OSError):
                    requests.append(connection.recv(65536))
                    answer(connection)

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1], requests
    finally:
        listener.close()


def endless(chunk: bytes) -> Callable[[socket.socket], object]:
    def answer(connection: socket.socket) -> None:
        while True:
            connection.sendall(chunk)

    return answer


def drip(connection: socket.socket) -> None:
    for _ in range(40):
        connection.sendall(b"H")
        time.sleep(0.05)


@pytest.mark.parametrize(
    ("answer", "want"),
    [
        (endless(b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n"), Outcome.TIMEOUT),
        (drip, Outcome.TIMEOUT),  # every byte resets a read timeout, not the total one
        (lambda c: (c.sendall(b"HTTP/1.1 200 OK\r\n"), endless(b"A: " + b"x" * 999 + b"\r\n")(c)),
         Outcome.FAILED),
        (lambda c: (c.sendall(b"HTTP/1.1 200 OK\r\n\r\n"), endless(b"x" * 65536)(c)),
         Outcome.COMPLETE),
        (lambda c: c.sendall(b"HTTP/1.1 302 x\r\nLocation: /" + b"a" * 60000 + b"\r\n\r\n"),
         Outcome.INVALID),
    ],
)  # fmt: skip
def test_a_hostile_server_cannot_outlast_or_outgrow_the_limits(
    monkeypatch: pytest.MonkeyPatch, answer: Callable[[socket.socket], object], want: Outcome
) -> None:
    async def resolve(_: str) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(safe_fetch, "is_public", lambda _: True)
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")  # must be ignored
    with server(answer) as (port, requests):
        monkeypatch.setattr(safe_fetch, "ALLOWED_PORTS", frozenset({port}))
        start = time.perf_counter()
        chain = asyncio.run(
            follow(f"http://name.test:{port}/a[b]|c?x={{y}}^", enabled=True, resolve=resolve,
                   limits=Limits(5, 0.5))
        )  # fmt: skip
        assert chain.outcome is want
        assert time.perf_counter() - start < 5
        # the request line is the parsed URL byte for byte, and the name is only the Host header
        assert requests[0].startswith(b"GET /a[b]|c?x={y}^ HTTP/1.1\r\n")
        assert f"Host: name.test:{port}\r\n".encode() in requests[0]

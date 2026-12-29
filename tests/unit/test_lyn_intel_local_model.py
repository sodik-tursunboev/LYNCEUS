"""The local model client talks to this computer and to nothing else, whatever the machine's proxy
settings say (deep review of core/llm and core/brain)."""

import asyncio
import http.server
import json
import threading
from collections.abc import Iterator

import pytest

from core.llm.ollama import LocalModelError, OllamaClient


class _Server(http.server.ThreadingHTTPServer):
    seen: list[str]


@pytest.fixture
def proxy() -> Iterator[_Server]:
    """A stand-in for a company proxy: it writes down every request that reaches it."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802  (the name http.server calls)
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            server.seen.append(f"{self.path} {body}")
            reply = json.dumps({"response": "from the proxy"}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args: object) -> None:
            pass

    server = _Server(("127.0.0.1", 0), Handler)
    server.seen = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def test_a_proxy_setting_never_gets_the_text_meant_for_the_local_model(
    monkeypatch: pytest.MonkeyPatch, proxy: _Server
) -> None:
    for name in ("no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    for name in ("http_proxy", "HTTP_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.server_port}")
    # nothing listens on port 9 here: without the proxy the only right outcome is "not reachable"
    client = OllamaClient("http://127.0.0.1:9", "fake")

    async def ask() -> str:
        try:
            return await client.generate("system", "PRIVATE MAIL TEXT", {})
        finally:
            await client.aclose()

    with pytest.raises(LocalModelError):
        asyncio.run(ask())
    assert proxy.seen == []

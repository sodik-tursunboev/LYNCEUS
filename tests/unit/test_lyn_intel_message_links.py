"""With LYNCEUS_INTEL_EMAIL_LINKS on, links from messages are looked up in worker threads while the
API answers on its own event loop: every lookup must reach the provider, whoever asked first."""

import asyncio
import http.server
import json
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from core.config import Settings
from core.contracts import ProviderStatus
from core.intel import virustotal
from core.intel.base import IntelOutcome, ProviderUnavailable, Query, Subject
from core.intel.http import make_client
from core.intel.rdap import Rdap
from core.intel.registry import build_intel

REPLY = json.dumps({"data": {"attributes": {"last_analysis_stats": {"malicious": 9}}}}).encode()


@pytest.fixture
def server() -> Iterator[http.server.ThreadingHTTPServer]:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # connections stay open, as the real services keep them

        def do_GET(self) -> None:  # noqa: N802  (the name http.server calls)
            self.send_response(200)
            self.send_header("Content-Length", str(len(REPLY)))
            self.end_headers()
            self.wfile.write(REPLY)

        def log_message(self, *args: object) -> None:
            pass

    class Server(http.server.ThreadingHTTPServer):
        request_queue_size = 64  # the default of 5 makes a burst of connections wait a second

    s = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


def test_lookups_from_threads_and_from_the_api_do_not_break_each_other(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, server: http.server.ThreadingHTTPServer
) -> None:
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(virustotal, "BASE", f"http://127.0.0.1:{server.server_port}/")
    monkeypatch.setattr(virustotal.VirusTotal, "limit", None)
    intel = build_intel(
        Settings(
            _env_file=None, data_dir=tmp_path, intel_providers="virustotal",
            virustotal_api_key="k", intel_email_links=True,
        )
    )  # fmt: skip
    assert intel is not None

    def subject(name: str) -> Subject:
        return Subject(name, "0" * 64, name, name)

    async def go() -> list[IntelOutcome]:
        out = []
        for n in range(4):
            out.append(await intel.query(subject(f"api{n}.test")))
            out.append(await asyncio.to_thread(intel.query_sync, subject(f"m{n}.test"), "email"))
        out += await asyncio.gather(
            *(
                asyncio.to_thread(intel.query_sync, subject(f"t{n}.test"), "email")
                for n in range(8)
            ),
            *(intel.query(subject(f"b{n}.test")) for n in range(8)),
        )
        await intel.aclose()
        return out

    results = [o.results[0].result for o in asyncio.run(go())]
    assert len(results) == 24
    assert {(r.status, r.detail) for r in results} == {
        (ProviderStatus.OK, "9 engines flag this domain")
    }


def test_a_registry_name_that_cannot_be_encoded_is_a_stated_answer() -> None:
    async def resolve(host: str) -> list[str]:
        raise UnicodeEncodeError("idna", host, 0, 1, "label too long")

    rdap = Rdap(make_client(), resolve=resolve)
    rdap._table, rdap._expires = {"test": "https://rdap.registry.test/"}, float("inf")
    with pytest.raises(ProviderUnavailable, match="does not resolve"):
        asyncio.run(rdap.lookup(Query(name="site.test")))

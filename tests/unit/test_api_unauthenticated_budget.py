"""A caller without a token must not use up what the agent needs. A web page can post to 127.0.0.1
without reading the answer, so every route that answers it is a way to spend a shared budget."""

from typing import Any

import pytest
from fastapi.testclient import TestClient

from core.api.app import create_app
from core.config import Settings

TOKEN = "test-token-for-unit-tests"  # pragma: allowlist secret
AUTH = {"Authorization": f"Bearer {TOKEN}"}
FILE = {"name": "a.pdf", "size": 1, "sha256": "0" * 64}
# what a page of another site can send without asking first: a simple request, no JSON type
FOREIGN = {"Content-Type": "text/plain", "Origin": "https://evil.test"}


def client(**over: Any) -> TestClient:
    settings = Settings(_env_file=None, api_token=TOKEN, **over)
    return TestClient(create_app(settings), base_url="http://127.0.0.1")


@pytest.mark.parametrize("headers", [FOREIGN, {}], ids=["a web page", "a local program"])
def test_sign_in_attempts_do_not_use_up_the_file_checks(headers: dict[str, str]) -> None:
    c = client(rate_limit_per_minute=3)
    for _ in range(10):
        c.post("/v1/console/session", content="{}", headers=headers)
    assert c.post("/v1/files/check", json=FILE, headers=AUTH).status_code == 200


def test_another_sites_page_can_neither_sign_in_nor_use_up_the_sign_ins() -> None:
    c = client(rate_limit_per_minute=3)
    for origin in (
        "https://evil.test",
        "null",
        "http://127.0.0.1:9999",
        "http://127.0.0.1.evil",
        "http://[bad",
    ):
        for _ in range(3):
            r = c.post("/v1/console/session", json={}, headers=AUTH | {"Origin": origin})
            assert r.status_code == 403, origin
    own = {"Origin": "http://127.0.0.1"}  # what the console's page sends
    assert c.post("/v1/console/session", json={}, headers=AUTH | own).status_code == 200
    assert c.post("/v1/console/session", json={}, headers=AUTH).status_code == 200


def test_sign_in_is_still_limited() -> None:
    c = client(rate_limit_per_minute=2)
    codes = [
        c.post("/v1/console/session", json={"code": "z" * 40}).status_code for _ in range(3)
    ]  # fmt: skip
    assert codes == [401, 401, 429]


def test_a_caller_without_a_token_does_not_use_up_the_page_openings() -> None:
    c = client(detonation_per_minute=1)
    for _ in range(3):
        r = c.post("/v1/urls/detonate", json={"url": "http://x.test/"})
        assert r.status_code == 401
    # detonation is off here, so 403 (not 429) says that the budget was still there
    r = c.post("/v1/urls/detonate", json={"url": "http://x.test/"}, headers=AUTH)
    assert r.status_code == 403


OPEN = {("GET", "/health"), ("POST", "/v1/console/session"), ("DELETE", "/v1/console/session")}


def test_every_other_route_refuses_a_caller_without_a_token(tmp_path: Any) -> None:
    c = client(database_url=f"sqlite:///{tmp_path / 'l.db'}", data_dir=tmp_path / "d")
    seen = set()
    for path, methods in c.app.openapi()["paths"].items():  # type: ignore[attr-defined]
        for method in map(str.upper, methods):
            seen.add((method, path))
            if (method, path) in OPEN:
                continue
            url = path.replace("{sha256}", "0" * 64)
            for name in ("action_id", "verdict_id"):
                url = url.replace("{" + name + "}", "00000000-0000-0000-0000-000000000000")
            for headers in (
                {},
                {"Authorization": "Bearer wrong"},
                {"Authorization": f"Basic {TOKEN}"},
            ):
                r = c.request(method, url, headers=headers)
                assert r.status_code == 401, (method, path, r.text)
    assert seen > OPEN and len(seen) > 15
    for path in ("/docs", "/redoc", "/openapi.json", "/console/", "/console"):
        assert c.get(path, headers=AUTH).status_code == 404

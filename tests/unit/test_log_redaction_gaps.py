"""Ways a secret could still reach the log: Python-style quotes, headers this project sends, the web
server's own error logger, and a line made slow on purpose."""

import io
import json
import logging
import logging.config
import time
from collections.abc import Iterator

import pytest
from uvicorn.config import LOGGING_CONFIG

from core.log import LynceusHandler, configure, redact_text

VALUE = "zzz999abc"  # pragma: allowlist secret


@pytest.mark.parametrize(
    "line",
    [
        f"{{'api_key': '{VALUE}'}}",
        f"{{'password': 'two words {VALUE}'}}",  # pragma: allowlist secret
        f'{{"password": "two words {VALUE}"}}',  # pragma: allowlist secret
        f'{{"token": "a\\"b {VALUE}"}}',
        f"password='{VALUE}'",
        f"password = {VALUE}",
        f"Auth-Key: {VALUE}",
        f"{{'x-apikey': b'{VALUE}'}}",
        f"Set-Cookie: {VALUE}",
        f"client_secret='{VALUE}",  # cut off before the closing quote
    ],
)
def test_a_secret_is_redacted_however_it_is_quoted(line: str) -> None:
    out = redact_text("failed with " + line + " | next")
    assert VALUE not in out and "[REDACTED]" in out


def test_what_follows_a_quoted_secret_is_kept() -> None:
    assert (
        redact_text("{'token': 'abc', 'status': 404}")
        == "{'token': '[REDACTED]', 'status': 404}"
    )  # fmt: skip
    kept = "passed 3 tests, status code: 404, scope=Mail.Read"
    assert redact_text(kept) == kept


@pytest.mark.parametrize(
    "part", ["a.", "a", "a-", "token ", "token'", 'token="', "token:  ", "://"]
)
def test_a_long_line_cannot_stall_the_log(part: str) -> None:
    began = time.perf_counter()
    redact_text(part * (65536 // len(part)))
    assert time.perf_counter() - began < 1.0


def test_a_long_scheme_still_hides_the_address() -> None:
    assert VALUE not in redact_text("x" * 200 + f"://host.test/{VALUE}")


@pytest.fixture
def logging_restored() -> Iterator[None]:
    names = (None, "uvicorn", "uvicorn.error", "uvicorn.access")
    kept = [(logging.getLogger(n), logging.getLogger(n)) for n in names]
    state = [(lg, list(lg.handlers), lg.level, lg.propagate) for lg, _ in kept]
    yield
    for lg, handlers, level, propagate in state:
        lg.handlers, lg.level, lg.propagate = handlers, level, propagate


def test_the_web_servers_error_log_is_redacted_too(
    logging_restored: None, capsys: pytest.CaptureFixture[str]
) -> None:
    """uvicorn configures its loggers first, then builds the app, which calls configure()."""
    logging.config.dictConfig(LOGGING_CONFIG)
    logging.getLogger("uvicorn.access").handlers = []  # what --no-access-log does
    logging.getLogger("uvicorn.access").propagate = False
    buf = io.StringIO()
    configure("INFO", buf)
    try:
        raise RuntimeError(f"no answer from https://host.test/reset?token={VALUE}")
    except RuntimeError as e:
        logging.getLogger("uvicorn.error").error("Exception in ASGI application\n", exc_info=e)
    logging.getLogger("uvicorn.access").info("GET /private")
    printed = capsys.readouterr()
    assert VALUE not in printed.err + printed.out + buf.getvalue()
    (line,) = buf.getvalue().splitlines()
    assert "Exception in ASGI application" in json.loads(line)["msg"]
    assert "host.test" in json.loads(line)["exc"]
    assert any(isinstance(h, LynceusHandler) for h in logging.getLogger().handlers)

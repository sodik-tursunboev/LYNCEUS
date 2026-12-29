"""What the headers of a message say must reach the rules, whatever the sender puts beside it."""

import pytest
from mailhelp import eml, parsed

EVIL = "dmarc=pass@evil.test"


def auth(header: str) -> tuple[str | None, str | None, str | None]:
    got = parsed(eml(extra_headers=[("Authentication-Results", header)])).headers.auth
    return got.spf, got.dkim, got.dmarc


def with_mail_from(sender: str) -> str:
    """The sender chooses the address in MAIL FROM, and the receiving server copies it."""
    return (
        f"mx.test; spf=pass (mx.test: domain of {sender} designates 192.0.2.1 as permitted sender)"
        f" smtp.mailfrom={sender}; dkim=fail header.d=x.test; dmarc=fail header.from=paypal.com"
    )


@pytest.mark.parametrize(
    "sender",
    [
        EVIL, "dkim=pass@evil.test", '"; dkim=pass; dmarc=pass "@evil.test', '"("@evil.test',
        '"a\\"; dmarc=pass "@evil.test', "dkim=pass.dmarc=pass@evil.test",
    ],
)  # fmt: skip
def test_the_sender_cannot_write_its_own_result(sender: str) -> None:
    assert auth(with_mail_from(sender)) == ("pass", "fail", "fail")


def test_the_usual_forms_are_read_as_before() -> None:
    assert auth("spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=x.test; dkim=none (not signed)") == (
        "pass", "none", None,
    )  # fmt: skip
    two = "mx; dkim=pass header.i=@a.test; dkim=fail header.i=@b.test; spf=softfail; dmarc=pass"
    assert auth(two) == ("softfail", "pass", "pass")
    assert auth("mx.test dmarc=fail") == (None, None, "fail")
    assert auth("mx.test; dmarc=strange") == (None, None, "unknown")

"""What the headers of a message say must reach the rules, whatever the sender puts beside it."""

import mailparse
import pytest
from limits import MAX_HTML_CHARS
from mailhelp import eml, parsed

EVIL = "dmarc=pass@evil.test"
RLO = chr(0x202E)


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


def raw(**headers: str) -> bytes:
    """A message whose headers are plain UTF-8, as RFC 6532 allows and mail programs show."""
    lines = [f"{k.replace('_', '-')}: {v}\r\n" for k, v in headers.items()]
    return ("".join(lines) + "\r\nhi").encode()


def test_headers_in_plain_utf_8_are_read_as_they_are_shown() -> None:
    scan = parsed(raw(From="P\u00e1yPal <x@evil.test>", Subject="Zap\u0142a\u0107 faktur\u0119"))
    assert scan.headers.from_[0].name == "P\u00e1yPal"
    assert scan.headers.subject == "Zap\u0142a\u0107 faktur\u0119"


def test_a_file_name_in_plain_utf_8_keeps_its_direction_marks() -> None:
    name = f'attachment; filename="faktura-\u017c{RLO}fdp.exe"'
    part = parsed(raw(From="a@x.test", Content_Disposition=name)).parts[0]
    assert part.filename is not None and part.filename.startswith("faktura-\u017c")
    assert part.filename.endswith("fdp.exe") and "bidi_filename" in part.flags


def test_a_header_in_another_encoding_does_not_stop_the_scan() -> None:
    data = "From: \u0418\u0432\u0430\u043d <x@evil.test>\r\nSubject: \u0444\r\n\r\nhi".encode(
        "cp1251"
    )
    assert parsed(data).headers.from_[0].domain == "evil.test"


def test_a_page_that_is_cut_says_so() -> None:
    link = '<a href="https://evil.test/">x</a>'
    html = "<p>" + "x " * (MAX_HTML_CHARS // 2) + link
    scan = parsed(eml(html=html))
    assert scan.links == [] and "part_bytes" in scan.limits_hit
    assert parsed(eml(html="<p>" + link)).limits_hit == []


@pytest.mark.parametrize(
    "sender", ["PayPal <s@paypal.com:80.evil.test>", "PayPal", "PayPal <>", '"PayPal" <support>']
)
def test_a_sender_without_a_readable_address_keeps_its_name(sender: str) -> None:
    got = mailparse.scan(raw(From=sender))["headers"]["from"]
    assert [a["name"] for a in got] == ["PayPal"] and got[0]["domain"] in ("", "80.evil.test")
    assert parsed(raw(From=sender)).headers.from_[0].name == "PayPal"


URL = "https://evil-site.test/login"
PAGE = f'<!-- x --><div><a href="{URL}">x</a></div>'.encode()


@pytest.mark.parametrize("name", ["a.html", "a.HTM", "a.shtml", "a.xhtml", "a.html. "])
def test_an_attached_page_is_read_whatever_type_it_is_sent_as(name: str) -> None:
    out = mailparse.scan(eml(attachments=[(name, PAGE, "application/octet-stream")]))
    assert [link["url"] for link in out["links"]] == [URL]
    other = mailparse.scan(eml(attachments=[("a.bin", PAGE, "application/octet-stream")]))
    assert other["links"] == []

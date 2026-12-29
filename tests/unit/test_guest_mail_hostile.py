"""One odd header must not cost a message its analysis: the sender chooses every byte of it."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from mailhelp import ok_result

from core.contracts import VerdictState
from core.email.engine import analyze_message
from core.email.models import MessageScan, WorkerReply
from core.sandbox import Limits, frame

GUEST = Path(__file__).parents[2] / "core" / "sandbox" / "guest" / "main.py"
HEAD = b"From: a@x.test\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
LURE = b'<html><a href="https://evil-site.test/x">https://www.paypal.com/login</a></html>'


def answer(raw: bytes) -> bytes:
    """The worker's real bytes: the guest program itself, run here without the sandbox."""
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(GUEST)],
        input=frame({"op": "mime"}, raw), capture_output=True, timeout=60, check=True,
    )  # fmt: skip
    return done.stdout


def parse(raw: bytes) -> MessageScan:
    reply = WorkerReply.model_validate_json(answer(raw))
    assert reply.scan is not None
    return reply.scan


def html(headers: bytes, body: bytes = LURE) -> bytes:
    return HEAD + headers + b"\r\n\r\n" + body


def charset(name: bytes, body: bytes = LURE) -> bytes:
    return html(b'Content-Type: text/html; charset="' + name + b'"', body)


ODD = {
    "unknown disposition": html(b"Content-Type: text/html\r\nContent-Disposition: foo"),
    "a codec that refuses to replace": charset(b"idna-"),
    "a NUL in the charset": charset(b"a\x00b"),
    "a long charset": charset(b"x" * 200),
    "1001 senders": b"From: a@x.test\r\n" * 1001 + html(b"Content-Type: text/html"),
    "half a surrogate pair in the body": charset(b"utf-7", b"+2AA-" + LURE),
    "half a surrogate pair in the subject": b"Subject: =?utf-7?Q?+2AA-?=\r\n"
    + html(b"Content-Type: text/html"),
    "half a surrogate pair in a file name": html(
        b"Content-Type: text/html\r\nContent-Disposition: attachment; filename*=utf-7''+2AA-.htm"
    ),
}


@pytest.mark.parametrize("name", sorted(ODD))
def test_an_odd_header_does_not_silence_the_message(name: str) -> None:
    result = analyze_message(ODD[name], run=lambda raw: ok_result(answer(raw)))
    assert result.report.reason is None
    assert result.report.verdict.state in (VerdictState.SUSPICIOUS, VerdictState.MALICIOUS)
    assert "email.link_text_brand_mismatch" in {s.rule_id for s in result.report.verdict.signals}


def test_an_unknown_disposition_counts_as_an_attachment() -> None:
    part = parse(html(b"Content-Type: text/plain\r\nContent-Disposition: foo", b"x")).parts[0]
    assert (part.disposition, part.attachment) == ("attachment", True)


# A mail client that does not know the charset shows the bytes as they are.
HIDING = {
    "an EBCDIC charset": charset(b"cp037"),
    "UTF-16 over plain text": charset(b"utf-16"),
    "Python's own escapes": charset(b"unicode escape", b"\\x3c!--" + LURE),
    "UTF-7": charset(b"utf-7", b"+ADwAIQAtAC0-" + LURE),
}


@pytest.mark.parametrize("name", sorted(HIDING))
def test_a_charset_cannot_hide_a_link_the_reader_sees(name: str) -> None:
    assert "https://evil-site.test/x" in [link.url for link in parse(HIDING[name]).links]


def test_a_charset_cannot_hide_a_link_in_plain_text() -> None:
    raw = html(b"Content-Type: text/plain; charset=cp037", b"go to https://evil-site.test/x now")
    assert [link.url for link in parse(raw).links] == ["https://evil-site.test/x"]


def test_real_text_in_such_a_charset_is_still_read() -> None:
    for name in ("cp037", "utf-16"):
        found = parse(charset(name.encode(), LURE.decode().encode(name)))
        assert "https://evil-site.test/x" in [link.url for link in found.links], name


def test_an_ordinary_charset_is_read_once() -> None:
    scan = parse(charset(b"iso-8859-2", LURE + "zażółć".encode("iso-8859-2")))
    assert len(scan.links) == 1 and scan.html.html_parts == 1 and "zażółć" in scan.excerpt


@pytest.mark.parametrize(
    ("given", "kept"),
    [
        (b"a" * 300 + b".js", ".js"),
        (b"invoice.pdf.js.", "invoice.pdf.js"),
        (b"invoice.pdf.js . ", "invoice.pdf.js"),
        (b"dir/evil.js/", "evil.js"),
    ],
)
def test_the_extension_windows_would_use_survives(given: bytes, kept: str) -> None:
    head = b'Content-Type: text/plain\r\nContent-Disposition: attachment; filename="'
    name = parse(html(head + given + b'"', b"x")).parts[0].filename
    assert name is not None and name.endswith(kept) and len(name) <= 255


def test_the_answer_is_one_json_document() -> None:
    assert json.loads(answer(ODD["half a surrogate pair in the body"]))["ok"] is True


@pytest.mark.parametrize("char", ["\x01", "\U0001f600"])
def test_links_that_grow_on_the_way_out_stay_under_the_output_cap(char: str) -> None:
    links = "".join(f'<a href="https://e.test/{i}{char * 8000}">x</a>' for i in range(140))
    out = answer(html(b"Content-Type: text/html; charset=utf-8", LURE + links.encode()))
    assert len(out) < Limits().max_output_bytes // 2
    scan = WorkerReply.model_validate_json(out).scan
    assert scan is not None and "links" in scan.limits_hit and len(scan.links) > 10

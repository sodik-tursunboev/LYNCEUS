"""A file named .html is read by the browser as a page whatever its first bytes are, so what stands
in front of the page must not switch off the page checks."""

from email.message import EmailMessage

import filehelp as fh
import pytest
from mailhelp import analyze
from test_file_engine import judge, rules

PAGE = (
    '<script>var b = new Blob([atob("QUJD")]); var a = document.createElement("a");'
    'a.href = URL.createObjectURL(b); a.download = "x.zip"; a.click();</script>'
)
FRONT = {
    "comment": f"<!-- saved page -->{PAGE}".encode(),
    "long comment": f"<!--{'x' * 5000}-->{PAGE}".encode(),
    "div": f"<div>Your document</div>{PAGE}".encode(),
    "utf-16": f"<html>{PAGE}</html>".encode("utf-16"),
    "bitmap marker": f"BM{PAGE}".encode(),
    "program marker": f"MZ{PAGE}".encode(),
    "control bytes": b"\x01\x02\x03" * 2000 + PAGE.encode(),
}


@pytest.mark.parametrize("front", FRONT)
def test_a_downloaded_page_is_checked_whatever_it_starts_with(front: str) -> None:
    assert "email.html_smuggling" in rules(judge("invoice.html", FRONT[front]))


@pytest.mark.parametrize("front", [k for k in FRONT if k != "utf-16"])
def test_an_attached_page_is_checked_whatever_it_starts_with(front: str) -> None:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@sender.test", "b@example.test", "invoice"
    msg.set_content("see the attachment")
    msg.add_attachment(FRONT[front], "application", "octet-stream", filename="invoice.html")
    signals = {s.rule_id for s in analyze(msg.as_bytes()).report.verdict.signals}
    assert "email.html_smuggling" in signals


def test_what_else_a_page_is_stays_reported() -> None:
    padded = b"<html>" + fh.make_zip({"invoice.scr": b"MZ"})
    assert judge("invoice.html", padded).report.files == judge("invoice.bin", padded).report.files


def test_other_text_files_are_not_read_as_pages() -> None:
    plain = rules(judge("readme.md", f"<div>how it works</div>{PAGE}".encode()))
    assert "email.html_smuggling" not in plain

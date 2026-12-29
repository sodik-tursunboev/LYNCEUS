"""H1 A6 promises that a message Lynceus could not examine to the end is never silent. These are the
ways a sender can bring that about besides a parser timeout: each must be announced as NOT_ANALYSED
(and ordinary mail must not be)."""

from collections.abc import Callable
from pathlib import Path

import pytest
from gmailhelp import FakeGmail
from mailhelp import PHISH_LINK, analyze, eml, in_process, in_process_inspect, ok_result

from core import sandbox
from core.email.engine import MAX_MESSAGE_BYTES, EmailAnalysis, analyze_message
from core.mailbox.gmail import GmailClient, make_client
from core.mailbox.sync import Mailbox, State

PDF = ("invoice.pdf", b"%PDF-1.7\n%%EOF\n", "application/pdf")


def announced(
    tmp: Path, raw: bytes, analyzer: Callable[[bytes], EmailAnalysis] = analyze
) -> list[tuple[object, object]]:
    fake = FakeGmail()
    fake.add("m1", raw)
    stored: list[EmailAnalysis] = []
    box = Mailbox(
        GmailClient(lambda: "t", make_client(fake.transport())), analyzer, stored.append,
        State(tmp / "state.json"), 2, fetch_gap=0, sleep=lambda _s: None,
    )  # fmt: skip
    box.poll()
    assert len(stored) == 1 and stored[0].report.verdict.state.value != "BENIGN"
    assert box.stats.unfinished == sum(f["state"] == "NOT_ANALYSED" for f in box.stats.flagged)
    return [(f["state"], f["rules"]) for f in box.stats.flagged]


@pytest.mark.parametrize("error", ["mime_too_deep", "memory"])
def test_a_message_the_parser_refuses_is_announced(tmp_path: Path, error: str) -> None:
    def refused(raw: bytes) -> EmailAnalysis:
        return analyze_message(raw, run=lambda _r: ok_result(f'{{"error": "{error}"}}'.encode()))

    assert announced(tmp_path, eml(), refused) == [("NOT_ANALYSED", [error])]


def test_a_message_over_our_limit_but_under_the_providers_is_announced(tmp_path: Path) -> None:
    big = eml(html=PHISH_LINK) + b"\r\n" + b"x" * MAX_MESSAGE_BYTES
    assert announced(tmp_path, big) == [("NOT_ANALYSED", ["too_large"])]


def test_a_link_pushed_past_the_scan_limits_is_announced(tmp_path: Path) -> None:
    decoys = "".join(f'<a href="https://site{n}.test/">x</a>' for n in range(500))
    padded = eml(html=decoys + PHISH_LINK)
    assert announced(tmp_path, padded) == [("NOT_ANALYSED", ["scan_limits"])]


def test_an_attachment_that_breaks_its_parser_is_announced(tmp_path: Path) -> None:
    def crashing(raw: bytes) -> EmailAnalysis:
        return analyze_message(
            raw, run=in_process, inspect_run=lambda _r, _p: ok_result(b"", "crashed")
        )

    assert announced(tmp_path, eml(attachments=[PDF]), crashing) == [
        ("NOT_ANALYSED", ["attachment_crashed"])
    ]


def test_a_flagged_message_is_announced_once_by_its_verdict(tmp_path: Path) -> None:
    def crashing(raw: bytes) -> EmailAnalysis:
        def down(_raw: bytes, _path: str) -> sandbox.Result:
            raise sandbox.SandboxUnavailable("no")

        return analyze_message(raw, run=in_process, inspect_run=down)

    flagged = announced(tmp_path, eml(html=PHISH_LINK, attachments=[PDF]), crashing)
    assert [state for state, _ in flagged] == ["SUSPICIOUS"]


@pytest.mark.parametrize(
    "raw",
    [
        eml(),
        b"\r\n \r\n",  # empty: there is nothing in it to miss
        eml(attachments=[("a.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 40, "application/x-7z")]),
        eml(attachments=[(f"{n}.png", b"\x89PNG\r\n\x1a\n%d" % n, "image/png") for n in range(12)]),
    ],
)
def test_ordinary_mail_is_not_announced(tmp_path: Path, raw: bytes) -> None:
    def fine(data: bytes) -> EmailAnalysis:
        return analyze_message(data, run=in_process, inspect_run=in_process_inspect)

    assert announced(tmp_path, raw, fine) == []

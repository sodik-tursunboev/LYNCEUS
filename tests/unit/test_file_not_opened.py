"""A file that stops the parser is still judged by what is known without opening it: its name,
where it came from and what its hash says. Otherwise breaking the parser would be
the way to an unflagged file."""

import json

import pytest
from mailhelp import ok_result

from core import sandbox
from core.contracts import ResponseAction, VerdictState
from core.files.engine import MAX_FILE_BYTES, FileAnalysis, analyze_file

RLO = chr(0x202E)
STOPS = {
    "timeout": ok_result(b"", "timeout"),
    "cpu_limit": ok_result(b"", "cpu_limit"),
    "memory_limit": ok_result(b"", "memory_limit"),
    "crashed": ok_result(b"", "crashed"),
    "gave up": ok_result(json.dumps({"error": "memory"}).encode()),
    "invalid": ok_result(b'{"ok": true, "file": {"kind": "exe"}}'),
}


def judge(name: str, result: sandbox.Result, data: bytes = b"abc", **kw: str) -> FileAnalysis:
    return analyze_file(name, len(data), "", data, run=lambda _d: result, **kw)  # type: ignore[arg-type]


@pytest.mark.parametrize("stop", sorted(STOPS))
@pytest.mark.parametrize("name", ["invoice.pdf.js", f"invoice{RLO}fdp.exe", "run.hta", "x.vbs"])
def test_breaking_the_parser_does_not_hide_a_dangerous_name(name: str, stop: str) -> None:
    v = judge(name, STOPS[stop]).report
    assert v.verdict.state is VerdictState.SUSPICIOUS, v.verdict.explanation
    assert v.inspected is False and "were not opened" in v.verdict.explanation
    assert "parser" in v.verdict.explanation  # and why


def test_a_dangerous_name_from_a_phishing_site_is_still_malicious() -> None:
    v = judge("invoice.pdf.js", STOPS["timeout"], origin_host="paypal-login-secure.test")
    assert v.report.verdict.state is VerdictState.MALICIOUS
    assert v.report.verdict.recommended_response is ResponseAction.QUARANTINE


def test_a_file_too_large_to_open_is_judged_like_one_whose_bytes_were_not_sent() -> None:
    big = b"a" * (MAX_FILE_BYTES + 1)
    sent = judge("invoice.pdf.js", STOPS["timeout"], big).report.verdict.state
    unsent = analyze_file("invoice.pdf.js", len(big), "ab" * 32, None).report.verdict.state
    assert sent is unsent is VerdictState.SUSPICIOUS


@pytest.mark.parametrize("name", ["setup.exe", "notes.txt", "report.pdf"])
def test_an_ordinary_name_stays_unknown_and_says_why(name: str) -> None:
    a = judge(name, STOPS["timeout"])
    assert (a.report.verdict.state, a.report.reason) == (VerdictState.UNKNOWN, "parser_timeout")


def test_a_sandbox_that_is_down_stays_an_error_so_the_agent_tries_again() -> None:
    def down(_d: bytes) -> sandbox.Result:
        raise sandbox.SandboxUnavailable("not built")

    a = analyze_file("invoice.pdf.js", 3, "", b"abc", run=down)
    assert (a.report.verdict.state, a.report.reason) == (VerdictState.ERROR, "sandbox_unavailable")


@pytest.mark.parametrize(
    "name",
    ["invoice.pdf.js.", "invoice.pdf.js . ", "a" * 300 + ".pdf.js", "C:\\x\\invoice.pdf.js\\"],
)
def test_the_extension_survives_what_stands_around_it(name: str) -> None:
    v = analyze_file(name, 3, "ab" * 32, None).report.verdict
    assert {"email.dangerous_attachment", "email.double_extension"} <= {
        s.rule_id for s in v.signals
    }

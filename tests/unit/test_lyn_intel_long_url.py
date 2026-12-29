"""Padding an address past the parser's limit must not hide it: a browser still opens it. And an
address read only in part is never called safe, not by its rules and not after a second scoring."""

from datetime import UTC, datetime

import pytest

from core.contracts import ProviderResult, ProviderStatus
from core.contracts import VerdictState as V
from core.detection.engine import analyze_url
from core.detonate.judge import judge
from core.detonate.models import PageReport
from core.intel.base import IntelOutcome, IntelResult
from core.risk.correlate import correlate

PAD = "?" + "a" * 9000


@pytest.mark.parametrize(
    "raw",
    [
        "https://paypal-login.test/" + PAD,
        "paypal-login.test/" + PAD,
        "https://paypal-login.test" + PAD,
        "https:\\\\paypal-login.test\\" + "a" * 9000,
        " " * 9000 + "https://paypal-login.test/",
        "ht\ntps://paypal" + "\t" * 9000 + "-login.test/",
    ],
)
def test_a_padded_phishing_address_keeps_its_verdict(raw: str) -> None:
    a = analyze_url(raw)
    short = analyze_url("https://paypal-login.test/")
    assert short.verdict.state in (V.SUSPICIOUS, V.MALICIOUS)
    assert a.verdict.state is short.verdict.state
    assert a.url is not None and a.url.host == "paypal-login.test"
    assert any("too long" in e.summary for e in a.evidence)
    assert a.reason == "too_long" and a.report().normalized_url is None


@pytest.mark.parametrize("url", ["https://www.paypal.com/", "https://plain.test/"])
def test_a_long_url_is_never_vouched_for(url: str) -> None:
    a = analyze_url(url + PAD)
    assert a.verdict.state is V.UNKNOWN
    opened = PageReport(status="ok", final_url=url, http_status=200, title="Hello")
    assert judge(a, opened).verdict.state is V.UNKNOWN
    clean = ProviderResult(
        provider="openphish", status=ProviderStatus.OK, state=V.UNKNOWN, latency_ms=1,
        detail="not listed", provenance="openphish", queried_at=datetime.now(UTC),
    )  # fmt: skip
    outcome = IntelOutcome((IntelResult(clean, {}),), ())
    assert correlate(a, outcome).verdict.state is V.UNKNOWN


@pytest.mark.parametrize(
    "raw",
    [
        "a" * 9000,
        "https://" + "a" * 9000 + "@evil.test/",
        "ht\ttps://" + "a" * 9000 + "@evil.test/",
    ],
)
def test_a_host_beyond_the_limit_is_not_guessed(raw: str) -> None:
    a = analyze_url(raw)
    assert a.url is None and a.reason == "too_long" and a.verdict.state is V.UNKNOWN

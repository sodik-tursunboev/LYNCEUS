"""Opening a page adds to a verdict and takes nothing away (deep review of core/detonate and
core/brain)."""

from datetime import UTC, datetime

import pytest

from core.contracts import Confidence, ProviderResult, ProviderStatus
from core.contracts import VerdictState as V
from core.detection.engine import UrlAnalysis, analyze_url
from core.detonate.judge import judge
from core.detonate.models import PageReport
from core.intel.base import IntelOutcome, IntelResult
from core.risk.correlate import correlate

PLAIN = "https://quiet-shop.test/a"


def listed(url: str = PLAIN) -> UrlAnalysis:
    """The address's verdict when one list has exactly this address."""
    result = ProviderResult(
        provider="openphish", status=ProviderStatus.OK, state=V.MALICIOUS, latency_ms=1,
        detail="this URL is on the list", provenance="OpenPhish", queried_at=datetime.now(UTC),
    )  # fmt: skip
    hit = IntelResult(result, {"listed": "url", "feed": "openphish"})
    return correlate(analyze_url(url), IntelOutcome((hit,), ()))


@pytest.mark.parametrize(
    "report",
    [
        PageReport(status="ok", final_url=PLAIN, http_status=200, title="Welcome"),
        PageReport(status="dead", error="err_name_not_resolved"),
    ],
)
def test_a_listed_address_keeps_its_confidence_when_its_page_is_opened(report: PageReport) -> None:
    start = listed()
    assert (start.verdict.state, start.verdict.confidence) == (V.SUSPICIOUS, Confidence.HIGH)
    after = judge(start, report)
    assert (after.verdict.state, after.verdict.confidence) == (V.SUSPICIOUS, Confidence.HIGH)
    assert after.verdict.risk_score == start.verdict.risk_score


def test_opening_a_page_gives_no_confidence_of_its_own() -> None:
    start = analyze_url("https://account-review.test/login")
    page = PageReport(status="ok", final_url=PLAIN, http_status=200, title="Welcome")
    assert judge(start, page).verdict.confidence is Confidence.LOW

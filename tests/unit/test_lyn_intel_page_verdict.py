"""Opening a page adds to a verdict and takes nothing away (deep review of core/detonate and
core/brain)."""

import asyncio
from datetime import UTC, datetime

import pytest

from core.brain.run import Brain
from core.contracts import Confidence, ProviderResult, ProviderStatus
from core.contracts import VerdictState as V
from core.detection.engine import UrlAnalysis, analyze_url
from core.detonate.judge import judge
from core.detonate.models import PageReport
from core.intel.base import IntelOutcome, IntelResult
from core.risk.correlate import correlate
from tests.unit.test_brain_page import FakeModel, answer, page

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


def brain(start_url: str, report: PageReport) -> set[str]:
    start = analyze_url(start_url)
    after = asyncio.run(Brain(FakeModel(answer()), 5).page(start, report, judge(start, report)))
    return {s.rule_id for s in after.verdict.signals}


def test_the_brain_judges_the_page_where_it_was_not_where_the_link_began() -> None:
    # a short link to PayPal's real sign-in page is no impersonation
    assert "brain.page_impersonation" not in brain(
        "https://short.test/x7", page("https://www.paypal.com/signin")
    )
    # a link on PayPal's own domain that leads to a copy elsewhere is
    assert "brain.page_impersonation" in brain(
        "https://www.paypal.com/out?to=x", page("https://plain-site.example/account")
    )

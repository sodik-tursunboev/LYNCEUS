# ruff: noqa: E501  (sample URLs are long literal lines)
"""When may an official domain be called BENIGN? Only when the link stays on it (deep review).

`www.google.com/url?q=<elsewhere>` is Google's redirector, not Google's site. Each case below is one
cheap way of writing that redirect so that the check did not see it and the verdict was BENIGN, 0.
Hosts are reserved names; nothing is fetched."""

import base64
import time

import pytest

from core.contracts import VerdictState as V
from core.detection.engine import analyze_url
from core.urls.parse import ParsedUrl, parse_url
from rules.url.content import hands_over_control


def b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode().rstrip("=")


def state(url: str) -> V:
    return analyze_url(url).verdict.state


def rules(url: str) -> set[str]:
    return {s.rule_id for s in analyze_url(url).verdict.signals}


G = "https://www.google.com/url?"
BING = "https://www.bing.com/"

NOT_VOUCHED = [
    # what a browser trims, drops or reads as a slash
    G + "q=%20https://evil.test/x",
    G + "q=%09https://evil.test/x",
    G + "q=ht%0Atps://evil.test/x",
    G + "q=/%5Cevil.test/x",
    G + "q=%5C/evil.test/x",
    G + "q=http:/evil.test/x",  # absolute from an https page: only `https:/x` is a path there
    G + "q=http:evil.test/x",
    G + "q=https:%5C%5Cevil.test/x",
    # the real parameter behind a hundred empty ones, or the address as the parameter's name
    G + "a&" * 100 + "q=https://evil.test/x",
    G + "https://evil.test/x",
    G + "https://evil.test/x?a=b&c=d",
    # a redirect inside a redirect, and a target of the same brand where anyone can publish
    G + "q=https://www.google.com/url?q=https://evil.test/x",
    G + "q=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%253A%252F%252Fevil.test",
    G + "q=https://www.youtube.com/redirect?q=https://evil.test/x",
    G + "q=https://sites.google.com/view/anything",
    "https://accounts.google.com/ServiceLogin?continue=https://docs.google.com/forms/d/x",
    # encoded more than once, or base64 that is not plain ASCII, is percent-encoded or has a prefix
    G + "q=https%25253A%25252F%25252Fevil.test",
    G + "x=" + b64("https://evil.test/\u00e9"),
    G + "x=" + b64("https%3a%2f%2fevil.test%2flogin"),
    G + "x=a1" + b64("https://evil.test/login"),
    # not at the start of the value: another separator, JSON, a character a redirector may trim
    G + "a=1;q=https://evil.test/x",
    G + "q=%7B%22u%22:%22https://evil.test%22%7D",
    G + "q=%E2%80%8Bhttps://evil.test/x",
    G + "q=https://www.google.com/%20https://evil.test/x",
    G + "q=intent://evil.test/x",
    # an address in the path
    "https://www.google.com/amp/evil.test/x",
    "https://www.google.com/amp/s/evil%2Etest/x",
    "https://www.google.com/redirect/https://evil.test/x",
    # endpoints that redirect to an address they do not show
    BING + "ck/a?!&&p=0123&u=a1" + b64("https://evil.test/login") + "&ntb=1",
    BING + "ck/a?p=0123",
    BING + "aclick?ld=e8&u=" + b64("https%3a%2f%2fevil.test"),
    "https://www.google.com/aclk?sa=L&ai=abc&adurl=",
    "https://www.linkedin.com/slink?code=abc",
    # nothing to read to the end: not vouched for
    G + "q=https://",
]


@pytest.mark.parametrize("url", NOT_VOUCHED)
def test_a_wrapped_redirect_on_an_official_domain_is_never_benign(url: str) -> None:
    v = analyze_url(url).verdict
    assert v.state is not V.BENIGN, url[:200]
    assert "Official domain" not in v.explanation


@pytest.mark.parametrize(
    "host",
    ["name.westeurope.cloudapp.azure.com", "gitlab.com", "wetransfer.com", "tenant.atlassian.net",
     "customervoice.microsoft.com", "lookerstudio.google.com", "groups.google.com",
     "storage.cloud.google.com", "acrobat.adobe.com", "express.adobe.com", "drive.proton.me",
     "t.me", "discord.gg", "paypal.me"],
)  # fmt: skip
def test_an_official_host_where_anyone_can_publish_is_never_benign(host: str) -> None:
    assert state(f"https://{host}/x") is V.UNKNOWN


def test_googles_redirector_is_not_vouched_for_without_a_scheme_either() -> None:
    assert state("https://www.google.com/url?q=evil.example") is V.UNKNOWN


def test_a_name_rented_from_azure_is_judged_like_any_other() -> None:
    """It belongs to whoever rented it, not to Microsoft."""
    bad = analyze_url("https://paypal-login.eastus.cloudapp.azure.com/signin").verdict
    assert "url.combosquat" in {s.rule_id for s in bad.signals}
    assert bad.state in (V.SUSPICIOUS, V.MALICIOUS)
    assert state("https://build-server-7.eastus.cloudapp.azure.com/") is V.UNKNOWN
    assert state("https://portal.azure.com/") is V.BENIGN


@pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com/",
        "https://www.google.com/search?q=weather+warsaw&hl=pl&ei=aHR0dGV4dA",
        "https://www.paypal.com/signin?returnUri=%2Fmyaccount%2Fsummary&state=%2F",
        "https://www.paypal.com/signin?returnUri=https%3A%2F%2Fwww.paypal.com%2Fmyaccount",
        "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F%3Ftab%3Dwm",
        "https://www.microsoft.com/pl-pl/windows?r=1&utm_source=a%20b",
        "https://www.amazon.de/dp/B000000000/ref=sr_1_1?keywords=http+adapter",
        "https://www.google.com/amp",
        "https://www.linkedin.com/slinky",
        "https://about.adobe.com/x",
    ],
)
def test_ordinary_pages_of_an_official_site_stay_benign(url: str) -> None:
    assert state(url) is V.BENIGN


# ---- the same spellings score as a redirect on any site ------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["%20https://phish.invalid/x", "/%5Cphish.invalid/x", "%5C/phish.invalid/x",
     "http:/phish.invalid/x", "ht%09tps://phish.invalid/x"],
)  # fmt: skip
def test_open_redirect_reads_the_value_as_a_browser_does(value: str) -> None:
    assert rules(f"https://go.portal.test/r?url={value}") == {"url.open_redirect"}


def test_open_redirect_is_not_hidden_behind_padding_parameters() -> None:
    assert "url.open_redirect" in rules(
        "https://go.portal.test/r?" + "a&" * 150 + "url=//b.invalid"
    )
    assert "url.prefilled_identity" in rules("https://p.test/?" + "a&" * 150 + "email=a@b.test")
    assert "url.credential_bait" in rules("https://p.test/?" + "a&" * 150 + "x=paypal-login")


def test_a_base64_target_with_non_ascii_text_or_a_raw_plus_is_still_read() -> None:
    accented = base64.b64encode("https://phish.invalid/\u00e9".encode()).decode()
    assert "url.encoded_target" in rules(f"https://go.portal.test/r?x={accented}")
    plus = base64.b64encode(b"https://phish.invalid/a?b>>>c~~~").decode()
    assert "+" in plus
    assert "url.encoded_target" in rules(f"https://go.portal.test/r?x={plus}")


@pytest.mark.parametrize(
    "url",
    [
        "http://192.168.1.1/start?next=http://192.168.1.1/home",  # a router
        "http://localhost:3000/start?next=http://localhost:3000/home",
        "https://app.example.test/start?next=https:/dashboard",  # a path on the same site
        "https://app.example.test/start?next=/dashboard",
    ],
)
def test_a_return_address_on_the_same_host_is_not_another_site(url: str) -> None:
    assert not rules(url) & {"url.open_redirect", "url.encoded_target"}


def test_hostile_queries_stay_cheap() -> None:
    for part in ("u=//google.pl&", "u=" + b64("https://google.pl/") + "&", "a&", "%25",
                 "q=https://www.google.com/url?"):  # fmt: skip
        u = parse_url((G + part * 4000)[:8192])
        assert isinstance(u, ParsedUrl)
        start = time.perf_counter()
        hands_over_control(u)
        assert time.perf_counter() - start < 1.0

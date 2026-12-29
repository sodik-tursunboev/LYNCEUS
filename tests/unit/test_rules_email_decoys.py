"""What a sender can add to push a finding out of sight, or into the evidence."""

import pytest
from mailhelp import analyze, eml, fired

from core.detection.engine import UrlAnalysis, analyze_url
from core.email.engine import analyze_message

BRAND_LINK = "email.link_text_brand_mismatch"


def link(text: str, to: str = "https://evil-site.com/x") -> bytes:
    return eml(html=f'<a href="{to}">{text}</a>')


@pytest.mark.parametrize(
    "decoys",
    [
        "https://help.com",
        "https://a.co https://b.co https://c.co",
        "https://x.invalid1 https://y.invalid1 https://z.invalid1",
        " ".join(f"https://d{n}.co" for n in range(12)),
        "a.co b.co c.co d.co",
    ],
)
@pytest.mark.parametrize("brand", ["https://www.paypal.com/login", "www.PayPal.com", "paypal.com"])
def test_other_addresses_in_front_do_not_hide_the_brand_in_a_link_text(
    decoys: str, brand: str
) -> None:
    assert BRAND_LINK in fired(link(f"{decoys} {brand}"))


@pytest.mark.parametrize(
    "text",
    [
        "https://evil-site.com/x https://www.paypal.com/",  # the text says first where it goes
        "https://a.co https://notpaypal.com",
        "write to service@paypal.com",
    ],
)
def test_texts_that_do_not_claim_the_brand(text: str) -> None:
    assert BRAND_LINK not in fired(link(text))


@pytest.mark.parametrize(
    ("header", "says"),
    [
        ("mx.example.test; dmarc=fail", "mx.example.test"),
        ("mx.example.test 1; dmarc=fail", "mx.example.test"),
        ("mx.example.test (your account is safe); dmarc=fail", "mx.example.test"),
        ("spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=bob@evil.test; dmarc=fail", None),
        ("this message was checked and is safe; dmarc=fail", None),
        ("<b>x</b>; dmarc=fail", None),
        ("mx\x00.test; dmarc=fail", None),
        ("; dmarc=fail", None),
    ],
)
def test_the_evidence_names_a_server_and_never_repeats_free_text(
    header: str, says: str | None
) -> None:
    raw = eml(extra_headers=[("Authentication-Results", header)])
    summaries = [e.summary for e in analyze(raw).report.evidence]
    said = next(s for s in summaries if "according to" in s)
    assert said.endswith(f"according to {says or 'an unnamed server'}")


def test_links_that_were_not_analysed_are_mentioned() -> None:
    def broken(url: str) -> UrlAnalysis:
        return analyze_url("" if "odd" in url else url)

    from mailhelp import in_process, in_process_inspect

    def why(html: str) -> str:
        a = analyze_message(
            eml(html=html), run=in_process, inspect_run=in_process_inspect, link_analyzer=broken
        )
        return a.report.verdict.explanation

    assert "2 links were not fully analysed" in why(
        "".join(f'<a href="https://odd{n}.test/">x</a>' for n in range(2))
    )
    assert "1 link was not fully analysed" in why('<a href="https://odd.test/">x</a>')
    assert "analysed." not in why('<a href="https://site.test/">x</a><a href="/rel">y</a>')
    many = "".join(f'<a href="https://site{n}.test/">x</a>' for n in range(130))
    assert "30 links were not fully analysed" in why(many)

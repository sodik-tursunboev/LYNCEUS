"""Ordinary words hold brand letters by accident: purCHASE, pineAPPLE, REVOLUTion. A shop's own
login page must not be reported as a fake bank because of one; a real use of the brand counts."""

import re

import pytest

from core.detection.engine import analyze_url
from rules.url.data import brands, lists, official_domains


def brand_signs(url: str) -> set[str]:
    signals = analyze_url(url).verdict.signals
    return {s.rule_id for s in signals} & {
        "url.credential_bait", "url.brand_in_domain", "url.combosquat", "url.typosquat"
    }  # fmt: skip


@pytest.mark.parametrize(
    "url",
    [
        "https://shop-one.test/purchase/login",
        "https://shop-one.test/account/purchase-history/signin",
        "https://garden.test/pineapple/login",
        "https://easypurchase.test/login",
        "https://purchase-orders.test/",
        "https://purchase-login.test/",
        "https://history.test/revolution/account",
        "https://revolution-museum.test/",
        "https://openair.test/",
        "https://sklarna.test/",
    ],
)
def test_a_word_that_only_holds_the_letters_is_not_the_brand(url: str) -> None:
    assert brand_signs(url) == set()


@pytest.mark.parametrize(
    "url",
    [
        "https://site.test/secure/chase/login",
        "https://site.test/chaseonline/login",
        "https://site.test/purchase/chase/login",
        "https://site.test/mypaypal/login",
        "https://chase-purchase-login.test/",
        "https://paypal-purchase.test/",
        "https://applesupport.test/",
        "https://revolut-login.test/",
    ],
)
def test_the_brand_beside_such_a_word_still_counts(url: str) -> None:
    assert brand_signs(url)


def test_the_list_hides_no_brand() -> None:
    """Every word on it holds a brand term and is longer than it; none is a term or an official
    name itself, which would hide that brand everywhere."""
    terms = {t for b in brands() for t in b.terms}
    own = {re.split(r"\.", d)[0] for d in official_domains()}
    for word in lists()["holds_a_brand"]:
        assert word not in terms | own
        assert not any(word in name for name in terms | own), word

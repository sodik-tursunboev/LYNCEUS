"""Seven country suffixes (.ck .er .fk .jm .mm .np .pg) are on the Public Suffix List only as a
wildcard (`*.np`). They were "unknown suffixes", so a phishing site under .com.np was never looked
up and a link text naming a bank there was never compared with where the link goes."""

import pytest

from core.intel.egress import public_name
from core.urls import psl
from core.urls.parse import ParsedUrl, parse_url
from rules.email.links import shown_target


@pytest.mark.parametrize("suffix", ["com.np", "com.mm", "co.ck", "com.pg", "com.jm"])
def test_a_wildcard_suffix_is_a_known_suffix(suffix: str) -> None:
    host = f"www.some-new-bank.{suffix}"
    assert psl.known_suffix(host)
    u = parse_url(f"https://{host}/x")
    assert isinstance(u, ParsedUrl)
    assert public_name(u) == f"some-new-bank.{suffix}"
    shown = shown_target(f"Log in at {host} now")
    assert shown is not None and shown.registered_domain == f"some-new-bank.{suffix}"


def test_the_exception_to_a_wildcard_is_known_too() -> None:
    assert psl.known_suffix("www.ck")


@pytest.mark.parametrize("host", ["report.pdf", "printer.lan", "a.b.test", "np", "localhost"])
def test_other_names_are_still_unknown(host: str) -> None:
    assert not psl.known_suffix(host)

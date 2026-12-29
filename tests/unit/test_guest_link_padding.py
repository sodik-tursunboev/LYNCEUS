"""An address is cut at the URL cap before it leaves the sandbox. Characters a browser drops
must not push the address behind that cut."""

import htmlscan
import pytest
from limits import MAX_LINK_URL

from core.urls.parse import parse_url

REAL = "https://evil-site.test/login"
N = MAX_LINK_URL + 500
PADDED = {
    "spaces in front": " " * N + REAL,
    "control characters in front": "\x01" * N + REAL,
    "a mix in front": "\x01 \t\x1b" * N + REAL,
    "control characters behind": REAL + "\x01" * N,
    "line breaks in the scheme": "ht" + "\n" * N + "tps://evil-site.test/login",
    "tabs in the host": "https://evil-" + "\t\r\n" * N + "site.test/login",
}


def first(html: str) -> str:
    budget = htmlscan.Budget()
    htmlscan.scan_html(html, "1", budget)
    return str(budget.links[0]["url"])


@pytest.mark.parametrize("name", sorted(PADDED))
def test_padding_does_not_push_the_address_out(name: str) -> None:
    url = first(f'<a href="{PADDED[name]}">x</a>')
    assert len(url) < 100
    parsed = parse_url(url)
    assert parsed.host == "evil-site.test"
    if name != "spaces in front":  # and the host still sees that something was hidden there
        assert parsed.flags


def test_a_base_address_is_cut_the_same_way() -> None:
    budget = htmlscan.Budget()
    htmlscan.scan_html(f'<base href="{PADDED["control characters in front"]}">', "1", budget)
    assert budget.base is not None and budget.base.endswith(REAL)


def test_an_ordinary_or_really_long_address_is_not_changed() -> None:
    assert first('<a href="\x01https://a.test/\n\n1">x</a>') == "\x01https://a.test/\n\n1"
    assert first(f'<a href="{REAL}{"a" * N}">x</a>') == (REAL + "a" * N)[:MAX_LINK_URL]

"""No small input may keep the sandbox busy: past the CPU limit everything found is lost, so a slow
pattern is a way to switch the analysis off. Each case took ten seconds to hours before its fix."""

import time
from collections.abc import Callable

import htmlscan
import limits
import mailparse
import pytest

LIMIT = 5.0  # seconds of this process's own CPU time: the slowest case takes well under two


def quick(work: Callable[[], object]) -> object:
    start = time.process_time()
    out = work()
    spent = time.process_time() - start
    assert spent < LIMIT, f"{spent:.1f} s"
    return out


def page(text: str) -> htmlscan.Budget:
    budget = htmlscan.Budget()
    htmlscan.scan_html(text, "1", budget)
    return budget


LINK = '<a href="https://evil-site.test/">x</a>'
SHEET = "<style>" + "".join(f"t{i}.x{{display:block}}" for i in range(2000)) + "</style>"
PAGES = {
    "comments that never end in a style sheet": "<style>" + "/*x" * 60_000 + "</style>" + LINK,
    "one class with 2,000 tags": LINK + SHEET + ('<b class="' + "x " * 50 + '">') * 17_000,
    "500 links left open": LINK + "<a href=x>" * 499 + "a<b>" * 49_000,
    "end tags that close nothing": LINK + "<div>" * 200 + "</a>" * 400_000,
}


@pytest.mark.parametrize("name", sorted(PAGES))
def test_a_page_cannot_stall_the_scanner(name: str) -> None:
    found = quick(lambda: page(PAGES[name]))
    assert isinstance(found, htmlscan.Budget)
    assert "https://evil-site.test/" in [link["url"] for link in found.links]


SVGS = {
    "a run of opening brackets": "<svg><script>" + "<" * 300_000,
    "a link followed by blanks": "<svg><script>x</script><a href=" + " " * 300_000,
    "a quoted link followed by blanks": "<svg><script>x</script><a href='" + " " * 300_000,
    "blanks after data": "<svg><script>x</script><a href=data:" + " " * 300_000,
}


@pytest.mark.parametrize("name", sorted(SVGS))
def test_an_svg_cannot_stall_the_scanner(name: str) -> None:
    assert quick(lambda: htmlscan.svg_active(SVGS[name])) == ["script"]


def test_what_an_svg_can_do_is_still_seen() -> None:
    assert htmlscan.svg_active('<svg><a href = " java\u0073cript:x">') == ["javascript_link"]
    assert htmlscan.svg_active("<svg><a href='  data: text/html,x'>") == ["data_html_link"]
    assert htmlscan.svg_active('<svg title=">" onload = "x">') == ["event_handler"]
    assert htmlscan.svg_active("<svg><g id='a'\n onclick='x'>") == ["event_handler"]
    assert htmlscan.svg_active("<svg><text>5 < 6 and on = 1</text></svg>") == []


def test_a_style_rule_for_one_tag_still_counts_only_for_that_tag() -> None:
    css = "<style>.x{display:block} a.x{display:none} p.x{display:block}</style>"
    links = page(css + '<a class="x y" href="https://a.test/">1</a><p class="x">2').links
    assert links[0]["flags"] == ["hidden"]


def test_a_file_name_cannot_stall_the_scanner() -> None:
    words = b"=?utf-8?Q?a?= " * 60_000
    raw = b'From: a@x.test\r\nContent-Disposition: attachment; filename="' + words + b'"\r\n\r\nx'
    assert isinstance(quick(lambda: mailparse.scan(raw)), dict)


def test_deep_nesting_costs_neither_time_nor_the_parts_above_it() -> None:
    lure = 'Content-Type: text/html\r\n\r\n<a href="https://evil-site.test/">x</a>\r\n'
    deep = "".join(
        f"Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n" for i in range(3000)
    )
    head = "From: a@x.test\r\nContent-Type: multipart/mixed; boundary=top\r\n\r\n--top\r\n"
    raw = (head + lure + "--top\r\n" + deep + "x\r\n" * 300_000 + "--top--").encode()
    scan = quick(lambda: mailparse.scan(raw))
    assert isinstance(scan, dict)
    assert [link["url"] for link in scan["links"]] == ["https://evil-site.test/"]
    assert "depth" in scan["limits_hit"]
    assert mailparse.part_bytes(raw, "1.1") is not None


def test_tag_heavy_parts_share_one_budget() -> None:
    body = "Content-Type: text/html\r\n\r\n" + "<b>x</b>" * 2500 + "\r\n--b\r\n"
    raw = ("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" + body * 300).encode()
    scan = quick(lambda: mailparse.scan(raw))
    assert isinstance(scan, dict) and "html_tags" in scan["limits_hit"]


def test_a_flood_of_empty_parts_does_not_cost_the_first_ones() -> None:
    lure = 'Content-Type: text/html\r\n\r\n<a href="https://evil-site.test/">x</a>\r\n--b\r\n'
    head = "From: a@x.test\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
    raw = (head + lure + "\r\n--b\r\n" * 1_300_000).encode()
    scan = quick(lambda: mailparse.scan(raw))
    assert isinstance(scan, dict) and "parts" in scan["limits_hit"]
    assert [link["url"] for link in scan["links"]] == ["https://evil-site.test/"]
    assert len(scan["parts"]) == limits.MAX_PARTS - 1  # the container is the other one

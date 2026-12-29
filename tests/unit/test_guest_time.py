"""No small input may keep the sandbox busy: past the CPU limit everything found is lost, so a slow
pattern is a way to switch the analysis off. Each case took ten seconds to hours before its fix."""

import base64
import bz2
import gzip
import lzma
import time
import zlib
from collections.abc import Callable

import archives
import contentscan
import htmlscan
import limits
import mailparse
import pytest
import vbaanalyze
import vbaeval
import xlmscan

from core.email.engine import INSPECT_LIMITS, SANDBOX_LIMITS

# Seconds of this process's own CPU time: half of what the sandbox allows for a message, and for a
# file. The slowest case takes three on a desktop, and six on a hosted Windows runner.
LIMIT = SANDBOX_LIMITS.cpu_seconds / 2
FILE_LIMIT = INSPECT_LIMITS.cpu_seconds / 2


def quick(work: Callable[[], object], limit: float = LIMIT) -> object:
    start = time.process_time()
    out = work()
    spent = time.process_time() - start
    assert spent < limit, f"{spent:.1f} s"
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


DROPPER = 'Set s = CreateObject("WScript.Shell")\ns.Run "cmd /c x"\nDim a\n'
SCRIPTS = {
    "blank lines": DROPPER + "\n" * 400_000,
    "blanks after a word": DROPPER + "function" + " " * 390_000,
    "blanks after [char[]]": DROPPER + "[char[]]" + " " * 390_000,
    "blanks after .run": DROPPER + "x.run" + " " * 390_000,
    "codes without an end": DROPPER + "string.fromcharcode(" + "1," * 190_000,
}


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_a_script_cannot_stall_the_scanner(name: str) -> None:
    found = quick(lambda: contentscan.scan_content(SCRIPTS[name].encode(), None))
    assert isinstance(found, dict)
    assert found["family"] == "vbscript" and found["indicators"]["exec_shell"] >= 2


def test_a_deflated_layer_is_charged_for_what_it_becomes() -> None:
    def blob(n: int) -> str:
        text = f"var x{n} = 1; " * 70_000
        return base64.b64encode(zlib.compress(text.encode())[2:-4]).decode()

    script = DROPPER + "\n".join(f'a = "{blob(n)}"' for n in range(16))
    found = quick(lambda: contentscan.scan_content(script.encode(), None))
    assert isinstance(found, dict) and found["truncated"] and found["layers"] == 1


MACRO = 'Sub AutoOpen()\nShell "cmd /c x"\nEnd Sub\n'
MACROS = {
    "blank lines": MACRO + "\n" * 290_000,
    "blanks after run": MACRO + "Sub b()\nx = application.run" + " " * 290_000 + '"\nEnd Sub',
    "blanks after getobject": MACRO + "Sub b()\nx = getobject(" + " " * 290_000 + '"\nEnd Sub',
    "one long procedure behind every entry point": "".join(
        f"Sub {name}()\nbig\nEnd Sub\n" for name in sorted(vbaeval.AUTOEXEC - {"autoopen"})
    ) + MACRO + "Sub big()\n" + "x = x + 1\n" * 25_000 + "End Sub\n",
}  # fmt: skip


@pytest.mark.parametrize("name", sorted(MACROS))
def test_a_macro_cannot_stall_the_scanner(name: str) -> None:
    st = contentscan._State()  # noqa: SLF001
    quick(lambda: vbaanalyze.analyze([MACROS[name]], st))
    assert st.counts["macro_autoexec_reaches_sink"] == 1


def sheet(cells: str) -> bytes:
    run = '<c r="A1"><f>EXEC("cmd /c calc")</f></c>'
    return f'<?xml version="1.0"?><xm:macrosheet xmlns:xm="x">{run}{cells}</xm:macrosheet>'.encode()


def cell(ref: str, formula: str) -> str:
    return f'<c r="{ref}"><f>{formula}</f></c>'


SHEETS = {
    "cells that never close": '<c r="B1">' * 40_000,
    "tags that never close": "<c " * 120_000,
    "formulas that never close": '<c r="B1">' + "<f>" * 100_000,
    "a formula nested too deep": cell("B1", "(" * 1500 + "1"),
    "a value doubled forty times": cell("B1", '"' + "A" * 30_000 + '"')
    + "".join(cell(f"B{i}", f"B{i - 1}&amp;B{i - 1}") for i in range(2, 42)),
    "the longest value used everywhere": cell("B1", '"' + "A" * 32_000 + '"')
    + "".join(cell(f"C{i}", "EXEC(" + "&amp;".join(["B1"] * 6) + ")") for i in range(1, 8000)),
}


@pytest.mark.parametrize("name", sorted(SHEETS))
def test_a_macro_sheet_cannot_stall_or_break_the_scanner(name: str) -> None:
    found = quick(lambda: xlmscan.scan_xlm_xml(sheet(SHEETS[name])))
    assert isinstance(found, dict)
    assert found["indicators"]["exec_shell"] >= 1 and found["indicators"]["xlm_macro"] == 1
    assert found["truncated"] is True or name == "a value doubled forty times"


def test_a_macro_sheet_is_read_as_xml_not_as_text() -> None:
    one = '<c r=\'B2\'><f>&#69;XEC(CONCATENATE("cmd /c ","calc"))</f></c>'
    doc = f"<?xml version='1.0'?><x:s xmlns:x='u'>{one.replace('<c ', '<x:c ')}</x:s>"
    doc = doc.replace("</c>", "</x:c>").replace("<f>", "<x:f a='>'>").replace("</f>", "</x:f>")
    for data in (doc.encode(), doc.encode("utf-16")):
        assert xlmscan.scan_xlm_xml(data)["indicators"]["exec_shell"] >= 2
        assert "EXEC(" in xlmscan.excerpt(data)
    bomb = '<!DOCTYPE s [<!ENTITY a "aaaaaaaaaa">]><s><c r="A1"><f>EXEC("&a;")</f></c></s>'
    assert xlmscan.scan_xlm_xml(bomb.encode())["truncated"] is True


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


@pytest.mark.parametrize("pack", [gzip.compress, bz2.compress, lzma.compress])
def test_many_padded_streams_in_a_large_file_cost_no_time(pack: Callable[[bytes], bytes]) -> None:
    padded = (pack(b"") + bytes(4)) * 999 + pack(b"MZ" + bytes(100))
    found = quick(lambda: archives.scan_archive(padded + b"\x01" * (15 << 20)), FILE_LIMIT)
    assert isinstance(found, dict) and "exe" in str(found)  # the last stream is still read

"""A PDF must not hide what it does behind a bomb, a crowd of objects or bytes in front."""

import base64
import io
import zlib
from typing import Any

import filehelp as fh
import filescan
import pikepdf
import pytest
from test_guest_time import quick

URL = "https://evil-site.test/login"


def scan(data: bytes) -> dict[str, Any]:
    found = quick(lambda: filescan.inspect_data(data))
    assert isinstance(found, dict)
    return found


def pdf(*contents: tuple[bytes, list[str]], nodes: int = 0) -> bytes:
    """A document that runs JavaScript, with one page for each (stored content, filters)."""
    doc = pikepdf.new()
    for stored, filters in contents or ((b"", []),):
        doc.add_blank_page()
        stream = pikepdf.Stream(doc, b"")
        stream.write(stored, filter=pikepdf.Array([pikepdf.Name("/" + f) for f in filters]))
        doc.pages[-1].Contents = stream
    doc.Root.OpenAction = pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS="app.alert(1)")
    if nodes:
        launch = pikepdf.Dictionary(S=pikepdf.Name.Launch)
        others = [pikepdf.Dictionary(A=1) for _ in range(nodes)]
        doc.Root.Extra = pikepdf.Array([launch, *others])
    out = io.BytesIO()
    doc.save(out, compress_streams=False, stream_decode_level=pikepdf.StreamDecodeLevel.none)
    return out.getvalue()


LINK = f"BT ({URL}) Tj ET ".encode()
BOMB = zlib.compress(b"BT (a) Tj ET " * 12_000_000, 9)
FILTERS = {
    "none": (LINK, []),
    "flate": (zlib.compress(LINK), ["FlateDecode"]),
    "ascii85 and flate": (
        base64.a85encode(zlib.compress(LINK)) + b"~>",
        ["ASCII85Decode", "FlateDecode"],
    ),
    "hex and flate": (
        zlib.compress(LINK).hex().encode() + b">", ["ASCIIHexDecode", "FlateDecode"],
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", sorted(FILTERS))
def test_the_links_in_a_page_are_read_as_before(name: str) -> None:
    found = scan(pdf(FILTERS[name]))
    assert found["uris"] == [URL] and found["javascript"] >= 1 and found["limits"] == []


@pytest.mark.parametrize(
    "bomb", [(BOMB, ["FlateDecode"]), (zlib.compress(BOMB), ["FlateDecode", "FlateDecode"])]
)
def test_a_page_that_unpacks_to_gigabytes_costs_only_itself(bomb: tuple[bytes, list[str]]) -> None:
    found = scan(pdf(*[bomb] * 5, FILTERS["flate"]))
    assert found["javascript"] >= 1 and found["open_action"] is True
    assert found["uris"] == [URL] and found["limits"] == ["page_tree"]


def test_many_large_pages_stay_within_the_time() -> None:
    page = (zlib.compress(b"BT (a) Tj ET " * 150_000), ["FlateDecode"])
    assert scan(pdf(*[page] * 30))["javascript"] >= 1


def test_an_action_among_many_others_is_seen() -> None:
    assert scan(pdf(nodes=300))["launch"] == 1
    assert "objects" in scan(pdf(nodes=5000))["limits"]


def test_bytes_in_front_of_a_pdf_do_not_hide_it() -> None:
    found = scan(b"\n\n junk\n" + fh.PDF_JS)
    assert found["kind"] == "pdf" and found["javascript"] == 1
    assert scan(b"see the %PDF-1.7 header\n" * 20)["kind"] == "content"

"""Office reads its package parts as XML. A part written another way, or padded, means the same to
it and must mean the same here; and no part may keep the scan busy."""

import io
import zipfile
from typing import Any

import deephelp as d
import filescan
import pytest
from test_guest_time import FILE_LIMIT, quick

URL = "http://evil.test/t.dotm"
RELS = d.rels(("attachedTemplate", URL, True))
PART = "word/_rels/settings.xml.rels"


def scan(data: bytes) -> dict[str, Any]:
    found = quick(lambda: filescan.inspect_data(data), FILE_LIMIT)
    assert isinstance(found, dict) and found["kind"] == "archive"
    return found


def word(rels: bytes, **more: bytes) -> dict[str, Any]:
    return scan(d.ooxml({**more, PART: rels}))


def renamed(data: bytes, old: str, new: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as source, zipfile.ZipFile(buf, "w") as out:
        for name in source.namelist():
            out.writestr(name.replace(old, new), source.read(name))
    return buf.getvalue()


WRITTEN = {
    "as Word does": RELS,
    "single quotes": RELS.replace(b'"', b"'"),
    "character references": RELS.replace(b"http://", b"&#104;ttp&#x3a;//"),
    "a prefix": RELS.replace(b"<Relationship ", b"<r:Relationship ").replace(
        b"<Relationships ", b'<Relationships xmlns:r="x" '
    ),
    "utf-16": RELS.decode().encode("utf-16"),
    "a bracket in an attribute": RELS.replace(b"<Relationship ", b'<Relationship a=">" '),
    "seventy kilobytes of padding": RELS.replace(b"?>", b"?>" + b" " * 70_000),
    "a long address": RELS.replace(b"t.dotm", b"a" * 3000),
    "a wrapped address": RELS.replace(b"http://", b"mhtml:http://"),
    "twenty links in front": d.rels(
        *[("oleObject", f"http://a.test/{n}", True) for n in range(25)],
        ("attachedTemplate", URL, True),
    ),
}


@pytest.mark.parametrize("name", sorted(WRITTEN))
def test_a_remote_template_is_seen_however_it_is_written(name: str) -> None:
    found = word(WRITTEN[name])
    assert found["remote_template"] is True
    assert any("test/" in ref for ref in found["external_refs"])
    assert len(found["external_refs"]) <= 20 and all(len(u) <= 2048 for u in found["external_refs"])


def test_other_parts_and_names_do_not_hide_it() -> None:
    many = {f"word/_rels/a{n}.xml.rels": b"<x/>" for n in range(60)}
    assert scan(d.ooxml({**many, PART: RELS}))["remote_template"] is True
    lower = renamed(d.ooxml({PART: RELS}), "[Content_Types]", "[content_types]")
    assert scan(lower)["office"] == "word" and scan(lower)["remote_template"] is True


@pytest.mark.parametrize(
    "target", ["file:///C:\\Users\\a\\x.dotm", "\\\\server\\share\\x.dotm", "../x.xml", ""]
)
def test_a_template_that_is_not_on_the_web_is_no_finding(target: str) -> None:
    found = word(d.rels(("attachedTemplate", target, True)))
    assert found["remote_template"] is False and found["external_refs"] == []
    assert word(d.rels(("attachedTemplate", URL, False)))["remote_template"] is False


FIELD = '<w:document xmlns:w="u"><w:body>{}</w:body></w:document>'
RUN = "<w:r><w:instrText>{}</w:instrText></w:r>"
FIELDS = {
    "plain": FIELD.format(RUN.format(' DDEAUTO c:\\\\x "a"')),
    "split over runs": FIELD.format(RUN.format("DD") + RUN.format("EAU") + RUN.format("TO c:")),
    "character references": FIELD.format(RUN.format("&#68;&#68;&#69;AUTO c:")),
    "a simple field": FIELD.format("<w:fldSimple w:instr='DDE cmd'/>"),
    "behind 720 KB": FIELD.format("<w:p>x</w:p>" * 60_000 + RUN.format("DDEAUTO c:")),
}


@pytest.mark.parametrize("name", sorted(FIELDS))
def test_a_dde_field_is_seen_however_it_is_written(name: str) -> None:
    for part in ("word/document.xml", "word/header1.xml"):
        assert scan(d.ooxml({part: FIELDS[name].encode()}))["dde"] is True
    assert scan(d.ooxml({"word/document.xml": FIELDS[name].encode("utf-16")}))["dde"] is True


def test_ordinary_fields_are_no_dde() -> None:
    text = "".join(RUN.format(t) for t in (" PAGE ", ' HYPERLINK "http://a.test/dde x" ', "TOC"))
    assert scan(d.ooxml({"word/document.xml": FIELD.format(text).encode()}))["dde"] is False


BOOK = (
    "<workbook xmlns:r='x'><sheets><sheet name='a' sheetId='1' state='veryHidden' r:id='r0'/>"
    "</sheets><definedNames><definedName name='_xlnm.Auto_Open'>a!$A$1</definedName></definedNames>"
    "</workbook>"
)
MACRO = b"<s><c r='A1'><f>EXEC(\"cmd /c x\")</f></c></s>"


def test_a_macro_sheet_is_found_by_its_relationship_and_not_only_by_its_folder() -> None:
    for place in ("macrosheets/s1.xml", "worksheets/s1.xml", "/xl/other/Part.XML"):
        parts = {
            "xl/workbook.xml": BOOK.encode(),
            "xl/_rels/workbook.xml.rels": d.rels(("xlMacrosheet", place, False)),
            place.lstrip("/") if place.startswith("/") else "xl/" + place: MACRO,
        }
        found = scan(d.ooxml(parts, root="xl"))
        inside = [m["content"]["indicators"] for m in found["members"] if m["content"]]
        assert any("xlm_macro" in i and "autoexec" in i for i in inside), place
        assert any("xlm_hidden" in i for i in inside), (place, inside)


def test_a_macro_project_is_found_by_its_relationship() -> None:
    rels = d.rels(("vbaProject", "notes.bin", False))
    found = scan(d.ooxml({"word/_rels/document.xml.rels": rels, "word/notes.bin": b"\0" * 9}))
    assert found["vba_project"] is True


SLOW = {
    "tags that never close": d.ooxml({PART: b"<Relationship " * 40_000}),
    "sheets that never close": d.ooxml({"xl/workbook.xml": b"<sheet " * 60_000}, root="xl"),
    "sixty external links": d.ooxml(
        {f"xl/externalLinks/{n}.xml": b"<" * 500_000 for n in range(60)}, root="xl"
    ),
    "forty big parts": d.ooxml(
        {f"word/_rels/{n}.rels": b"<a>" + b"<b/>" * 120_000 for n in range(40)}
    ),
}


@pytest.mark.parametrize("name", sorted(SLOW))
def test_a_package_cannot_stall_the_scan(name: str) -> None:
    scan(SLOW[name])


def test_parts_that_were_not_read_are_reported() -> None:
    assert "members" in scan(SLOW["forty big parts"])["limits"]

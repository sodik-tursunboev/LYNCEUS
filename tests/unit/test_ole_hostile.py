"""An old-format Office file is a small file system. However its macro is stored, Office finds it,
so the scan has to; and what the scan leaves out it has to say."""

import struct
from typing import Any

import deephelp as d
import olescan
import pytest
from test_guest_time import quick

MACRO = 'Attribute VB_Name = "a"\nSub AutoOpen()\nShell "cmd /c x"\nEnd Sub\n'
RUSSIAN = "\u042d\u0442\u0430\u041a\u043d\u0438\u0433\u0430"


def scan(streams: dict[str, bytes], cut: int = 0) -> dict[str, Any]:
    data = d.cfb(streams)
    found = quick(lambda: olescan.scan_ole(data[: len(data) - cut]))
    assert isinstance(found, dict)
    return found


def project(modules: dict[str, tuple[bytes, bytes]], folder: str = "VBA") -> dict[str, bytes]:
    """(compiled part, source) by module name; the names are listed as Office lists them."""
    record, listed, out = d._record, b"", {}
    for name, (pcode, source) in modules.items():
        page = "cp1251" if name == RUSSIAN else "cp1252"
        listed += record(0x001A, name.encode(page)) + record(0x0032, name.encode("utf-16-le"))
        listed += record(0x0031, struct.pack("<I", len(pcode)))
        out[f"{folder}/{name}"] = pcode + d.ovba_compress(source)
    return {f"{folder}/dir": d.ovba_compress(listed), **out}


REAL = project({"ThisDocument": (b"\1" * 20, MACRO.encode())})
FILLER = b"x = x + 1\n" * 30_000
STORED = {
    "as usual": REAL,
    "a module with a Russian name": project({RUSSIAN: (b"", MACRO.encode())}),
    "an empty project in front": {"AVBA/dir": d.ovba_compress(b""), **REAL},
    "a harmless project in front": {**project({"m": (b"", b"Sub a()\nEnd Sub")}, "AVBA"), **REAL},
    "a list that names nothing": {**REAL, "VBA/dir": d.ovba_compress(b"")},
    "a list with a wrong place": {
        **REAL,
        "VBA/dir": d.ovba_compress(
            d._record(0x001A, b"ThisDocument") + d._record(0x0031, struct.pack("<I", 9999))
        ),
    },
    "forty-five streams in front": {**{f"x{n}": b"a" for n in range(45)}, **REAL},
    "padded modules in front": project(
        {**{f"M{n}": (b"", FILLER) for n in range(5)}, "Z": (b"", MACRO.encode())}
    ),
}


@pytest.mark.parametrize("name", sorted(STORED))
def test_the_macro_is_found_however_it_is_stored(name: str) -> None:
    found = scan(STORED[name])
    assert found["indicators"].get("macro_autoexec_reaches_sink") == 1, found
    assert found["truncated"] is (name == "padded modules in front")


def test_a_last_sector_that_is_not_filled_up_is_read() -> None:
    assert scan(REAL, cut=100)["indicators"]["macro_autoexec_reaches_sink"] == 1


def test_a_macro_is_read_before_the_other_streams(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(olescan, "_MAX_TOTAL", 9000)
    found = scan({"A": b"a" * 8000, "B": b"b" * 8000, **REAL})
    assert found["indicators"]["macro_autoexec_reaches_sink"] == 1 and found["truncated"]


def test_a_file_that_cannot_be_read_says_so() -> None:
    assert olescan.scan_ole(d.cfb(REAL)[:600])["truncated"] is True


def test_compiled_code_full_of_commands_is_searched_once() -> None:
    noise = b"\0".join(b"powershell %06d" % n for n in range(1000))
    found = scan(project({f"M{n}": (noise, b"Sub a()\nEnd Sub") for n in range(3)}))
    assert found["indicators"]["vba_stomped"] == 30
    many = [(noise * 11, "Sub a()\nEnd Sub")] * 200
    st = olescan.contentscan._State()
    said = quick(lambda: [r for p, s in many for r in olescan._pcode_checks(p, s, st)])
    assert isinstance(said, list) and len(said) >= 200_000

"""An archive is made by the attacker, and the program that unpacks it is more forgiving than a
parser. What such a program still unpacks must be seen here too, or the limit must be stated."""

import bz2
import gzip
import io
import lzma
import struct
import zipfile
from typing import Any

import archives
import deephelp as d
import filehelp as fh
import filescan
import pytest
from test_guest_time import FILE_LIMIT, quick

SCRIPT = d.VBS_DROPPER.encode()
ZIP = fh.make_zip({"a.vbs": SCRIPT})
CENTRAL, LOCAL = ZIP.rfind(b"PK\x01\x02"), ZIP.find(b"PK\x03\x04")


def scan(data: bytes) -> dict[str, Any]:
    found = quick(lambda: filescan.inspect_data(data), FILE_LIMIT)
    assert isinstance(found, dict)
    return found


def runs_a_program(found: dict[str, Any]) -> bool:
    inside = [m["content"]["indicators"] for m in found["members"] if m["content"]]
    return any("exec_shell" in i for i in inside)


def patched(at: int, fmt: str, value: int, data: bytes = ZIP) -> bytes:
    out = bytearray(data)
    struct.pack_into(fmt, out, at, value)
    return bytes(out)


def damaged_tail(data: bytes) -> bytes:
    return data[:-6] + bytes(b ^ 0x55 for b in data[-6:])


READABLE = {
    "a wrong checksum": patched(LOCAL + 14, "<I", 1, patched(CENTRAL + 16, "<I", 1)),
    "another name in its own header": patched(LOCAL + 30, "B", ord("b")),
    "the encryption flag in its own header": patched(LOCAL + 6, "<H", 1),
    "a declared size of nothing": patched(CENTRAL + 24, "<I", 0),
    "bytes in front": b"xxxx" + ZIP,
    "bytes in front, inside a zip": fh.make_zip({"a.dat": b"xxxx" + ZIP}),
    "sixty-five decoys": fh.make_zip({**{f"{n}.txt": b"x" for n in range(65)}, "a.vbs": SCRIPT}),
    "2,001 decoys": fh.make_zip({**{f"{n}.txt": b"x" for n in range(2001)}, "a.vbs": SCRIPT}),
    "three megabytes of decoys": fh.make_zip(
        {**{f"{n}.txt": b"x y " * 130_000 for n in range(6)}, "a.vbs": SCRIPT}
    ),
    "a second gzip stream": gzip.compress(b"hello") + gzip.compress(SCRIPT),
    "a second bzip2 stream": bz2.compress(b"hello") + bz2.compress(SCRIPT),
    "a second xz stream": lzma.compress(b"hello") + b"\0" * 8 + lzma.compress(SCRIPT),
    "gzip with a wrong checksum": damaged_tail(gzip.compress(SCRIPT)),
    "gzip with something behind it": gzip.compress(SCRIPT) + b"junk",
    "a cut gzip": gzip.compress(SCRIPT * 40)[:-30],
}  # fmt: skip


@pytest.mark.parametrize("name", sorted(READABLE))
def test_a_script_is_found_in_a_damaged_or_padded_archive(name: str) -> None:
    found = scan(READABLE[name])
    assert found["kind"] == "archive" and runs_a_program(found), found


def test_a_tar_split_over_two_gzip_streams_is_read_whole() -> None:
    tar = fh.make_tar({"a.txt": b"x", "b.vbs": SCRIPT})
    found = scan(gzip.compress(tar[:1024]) + gzip.compress(tar[1024:]))
    assert found["exts"] == {"txt": 1, "vbs": 1} and runs_a_program(found)


@pytest.mark.parametrize(
    "name", ["invoice.pdf.js.", "invoice.pdf.js . ", "x/" * 700 + "invoice.pdf.js", "a.pdf.js\\"]
)
def test_the_name_an_entry_gets_on_windows_is_the_one_reported(name: str) -> None:
    found = scan(fh.make_zip({name: SCRIPT}))
    if name.endswith("\\"):  # a folder: nothing is unpacked under that name
        return
    assert found["exts"] == {"js": 1} and found["double_pairs"] == [["pdf", "js"]]
    assert found["members"][0]["ext"] == "js"


def test_an_entry_that_cannot_be_read_is_reported_and_the_rest_is_read() -> None:
    both = fh.make_zip({"a.vbs": SCRIPT, "b.bin": b"b" * 500})
    found = scan(patched(both.rfind(b"PK\x01\x02") + 10, "<H", 9, both))  # a method Python lacks
    assert found["limits"] == ["bad_archive"] and runs_a_program(found)


def test_an_entry_that_asks_for_gigabytes_of_memory_costs_only_itself() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("b.bin", b"\0" * 4000, zipfile.ZIP_LZMA)
        zf.writestr("a.vbs", SCRIPT)
    out = bytearray(buf.getvalue())
    at = out.find(b"b.bin") + 5
    out[at + 5 : at + 9] = b"\xff\xff\xff\xff"  # the dictionary size
    found = scan(bytes(out))
    assert found["limits"] == ["bad_archive"] and runs_a_program(found)


def test_running_out_of_memory_keeps_what_was_found(monkeypatch: pytest.MonkeyPatch) -> None:
    real, calls = archives.detect_magic, []

    def detect(data: bytes) -> str | None:
        calls.append(1)
        if len(calls) > 3:  # the file itself (twice) and its first entry
            raise MemoryError
        return real(data)

    monkeypatch.setattr(archives, "detect_magic", detect)
    found = archives.scan_archive(fh.make_zip({"a.vbs": SCRIPT, "b.txt": b"x"}))
    assert runs_a_program(found) and "bad_archive" in found["limits"]


def test_what_is_left_out_is_stated() -> None:
    many = {f"{n}.vbs": SCRIPT + b"' " + b"x y " * 100_000 for n in range(12)}
    assert "members" in scan(fh.make_zip(many))["limits"]


def test_a_browser_extension_package_is_not_taken_for_an_archive() -> None:
    assert scan(b"Cr24\x03\0\0\0\0\0\0\0" + ZIP).get("kind") != "archive"


STREAMS = {
    "2,000 entries over one bomb": None,
    "a bomb": gzip.compress(b"\0" * 60_000_000),
    "a hundred thousand streams": gzip.compress(b"x") * 100_000,
    "three hundred damaged entries": None,
}


def overlapping(entries: int, packed: bytes, size: int) -> bytes:
    """Many directory entries that all point at the same data."""
    one = fh.make_zip({"a.bin": b"x"})
    at = one.find(b"PK\x01\x02")
    head = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 8, 0, 0, 0, len(packed), size, 5, 0)
    body = head + b"a.bin" + packed
    entry = bytearray(one[at : one.rfind(b"PK\x05\x06")])
    struct.pack_into("<3I", entry, 16, 0, len(packed), size)
    directory = bytes(entry) * entries
    end = struct.pack(
        "<4s4H2IH", b"PK\x05\x06", 0, 0, entries, entries, len(directory), len(body), 0
    )
    return body + directory + end


@pytest.mark.parametrize("name", sorted(STREAMS))
def test_a_bomb_costs_little_and_is_reported(name: str) -> None:
    import zlib

    deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    if name == "2,000 entries over one bomb":
        packed = deflate.compress(b"\0" * 40_000_000) + deflate.flush()
        data = overlapping(2000, packed, 500_000)
    elif name == "three hundred damaged entries":
        packed = deflate.compress(bytes(range(256)) * 900) + deflate.flush()
        data = overlapping(300, packed[:-1] + b"\xff" * 60_000, 500_000)
    else:
        data = STREAMS[name] or b""
    assert scan(data)["limits"]

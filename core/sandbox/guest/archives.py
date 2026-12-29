"""Archive inspection by listing. Standard library only; runs inside the sandbox on hostile input.

Nothing is extracted or written to disk. Entry data is read only to learn its type (a few KB) or,
for an archive inside an archive, up to MAX_NESTED_BYTES; every byte read is charged to one budget,
so a bomb is reported (declared sizes, ratios, limits) and never expanded. It reports facts about
names, types and sizes; the host's rules decide what is dangerous.

The programs people unpack with are forgiving, so this is too: a wrong checksum, a name that differs
in an entry's own header or bytes in front of the archive hide nothing. What cannot be read costs
only itself and is reported in `limits`.
"""

import bz2
import hashlib
import io
import lzma
import posixpath
import re
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from contextlib import suppress
from functools import partial
from typing import Any

import contentscan
import xlmscan
from filetype import detect_magic
from limits import (
    MAX_ARCHIVE_BUDGET,
    MAX_ARCHIVE_DEPTH,
    MAX_ENTRIES,
    MAX_EXTS,
    MAX_MEMBER_BYTES,
    MAX_MEMBER_TOTAL,
    MAX_MEMBERS,
    MAX_NAME_CHARS,
    MAX_NESTED_BYTES,
    MAX_PACKAGE_BYTES,
    MAX_PACKAGE_PART,
    MAX_REPAIRS,
    MAX_SNIFF,
    MAX_STREAMS,
    MAX_UNPACK_MEMORY,
    MAX_URI_CHARS,
)

_EXT = re.compile(r"^[a-z0-9]{1,10}$")
_DRIVE = re.compile(r"^[A-Za-z]:")
_SPLIT = re.compile(r"[\\/]")
_ARCHIVES = {"zip", "gz", "bz2", "xz", "tar"}
_MAX_PAIRS = 10
# Read first, so that no number of harmless entries in front uses up the limits: what makes an
# Office file do something, then what Windows or Office runs. The order decides nothing else.
_PACKAGE = re.compile(
    r"\[content_types\]\.xml$|.*\.rels$|.*vbaproject\.bin$|xl/(?:workbook\.xml$|macrosheets/)"
)
_FIRST = frozenset(
    {
        "exe", "scr", "com", "pif", "cpl", "dll", "msi", "jar", "js", "jse", "vbs", "vbe", "wsf",
        "wsh", "hta", "ps1", "bat", "cmd", "lnk", "url", "reg", "chm", "docm", "dotm", "xlsm",
        "xltm", "xlam", "xlsb", "pptm", "ppam", "doc", "xls", "ppt", "rtf", "html", "htm",
        "shtml", "svg",
    }
)  # fmt: skip
_LOOK_INSIDE = {
    None,
    "lnk",
    "ole",
    "exe",
    "rtf",
    "html",
    "svg",
}  # kinds whose contents are searched
# A target on the web, also inside the wrappers that make Office fetch it through another component
_WEB = re.compile(r"\s*((?:mhtml:|its:|mk:@msitstore:)*)\s*(https?://.{4,})", re.I | re.S)
_DDE_FIELD = re.compile(r"dde(?:auto)?\b", re.I)
_FIELD_PARTS = re.compile(
    r"word/(?:document|header|footer|footnotes|endnotes|comments)\w*\.xml$|xl/externallinks/[^/]*$"
)
_DDE = re.compile(rb"(?i)\bddeauto\b|>\s*dde\s|<[\w:]*ddelink\b")
_OFFICE_ROOTS = (("word/", "word"), ("xl/", "excel"), ("ppt/", "powerpoint"))
_EXTERNAL_TYPES = {
    "attachedtemplate",
    "oleobject",
    "frame",
    "externallinkpath",
    "subdocument",
    "package",
}


def _pieces(name: str) -> list[str]:
    """An entry's file name split at its dots, in lower case and as Windows creates the file:
    without the dots and blanks at its end. The last piece of two or more is the extension."""
    last = _SPLIT.split(name)[-1][-MAX_NAME_CHARS:].lower().strip()
    return [piece.strip() for piece in last.rstrip(". ").split(".")]


class _State:
    def __init__(self) -> None:
        self.entries = 0
        self.total = 0
        self.ratio = 0.0
        self.encrypted = 0
        self.traversal = 0
        self.nested = 0
        self.depth = 0
        self.exts: dict[str, int] = {}
        self.magics: dict[str, int] = {}
        self.pairs: list[list[str]] = []
        self.limits: set[str] = set()
        self.left: int = MAX_ARCHIVE_BUDGET
        self.repairs = MAX_REPAIRS  # damaged streams that may still be read bit by bit
        self.members: list[dict[str, Any]] = []
        self.member_left: int = MAX_MEMBER_TOTAL
        self.office: str | None = None
        self.vba_project = False
        self.remote_template = False
        self.dde = False
        self.external_refs: list[str] = []
        self.package_left = MAX_PACKAGE_BYTES  # of the parts read to learn the facts above
        self.xlm_sheets: set[str] = set()  # macro sheets by relationship, wherever they are kept
        self.xlm_auto = (
            False  # the workbook has an Auto_Open name (its Excel 4.0 macros run on opening)
        )
        self.xlm_hidden: set[str] = set()  # macro sheets (by part name) the workbook hides

    def member(self, name: str, body: bytes, magic: str | None) -> None:
        """Hash one entry and, for the kinds that can hold code, look inside it."""
        if len(self.members) >= MAX_MEMBERS:
            self.limits.add("members")
            return
        pieces = _pieces(name)
        ext = pieces[-1] if len(pieces) > 1 else ""
        content = None
        looks = magic in _LOOK_INSIDE
        part = _part_name(name)
        sheet = part in self.xlm_sheets or part.startswith("xl/macrosheets/")
        sheet = sheet and not part.endswith((".rels", ".bin"))
        if (sheet or looks) and self.member_left < len(body):
            self.limits.add("members")  # hashed, but not looked into
        elif sheet:
            self.member_left -= len(body)  # an Excel 4.0 macro sheet: formulas, read as such
            content = xlmscan.scan_xlm_xml(body, self.xlm_auto, part in self.xlm_hidden)
        elif looks:
            self.member_left -= len(body)
            found = contentscan.scan_content(body, magic)
            content = None if found.get("kind") == "none" else found
        self.members.append(
            {
                "sha256": hashlib.sha256(body).hexdigest(),
                "size": len(body),
                "ext": ext if _EXT.match(ext) else None,
                "magic": magic,
                "content": content,
            }
        )

    def charge(self, n: int) -> None:
        self.left -= n
        if self.left < 0:
            self.limits.add("decompressed_bytes")

    @property
    def spent(self) -> bool:
        return self.left < 0

    def entry(self, name: str, size: int, packed: int | None, encrypted: bool) -> None:
        self.entries += 1
        self.total = min(self.total + max(size, 0), 1 << 50)
        if packed is not None and size > 0:
            self.ratio = min(max(self.ratio, size / max(packed, 1)), 1e12)
        parts = _SPLIT.split(name)
        if ".." in parts or name.startswith(("/", "\\")) or _DRIVE.match(name) or "\x00" in name:
            self.traversal += 1
        if encrypted:
            self.encrypted += 1
        pieces = _pieces(name)
        if len(pieces) < 2:
            return
        inner, ext = pieces[-2:]
        key = ext if _EXT.match(ext) else "(odd)"
        if key in self.exts or len(self.exts) < MAX_EXTS:
            self.exts[key] = self.exts.get(key, 0) + 1
        pair = [inner, ext]
        if (
            len(pieces) >= 3
            and _EXT.match(inner)
            and _EXT.match(ext)
            and pair not in self.pairs
            and len(self.pairs) < _MAX_PAIRS
        ):
            self.pairs.append(pair)

    def sniff(self, head: bytes) -> str | None:
        magic: str | None = detect_magic(head)
        if magic is None and is_padded_zip(head):
            magic = "zip"
        if magic:
            self.magics[magic] = self.magics.get(magic, 0) + 1
        return magic


def _safe_read(st: _State, reader: Any, n: int) -> bytes:
    try:
        data = bytes(reader.read(n))
    except (MemoryError, RecursionError):
        raise
    except Exception:  # noqa: BLE001  (a hostile archive may raise anything; it just reads as empty)
        st.limits.add("bad_archive")
        return b""
    st.charge(len(data))
    return data


# ---- compressed streams ------------------------------------------------------------------------
_DAMAGED = (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError)


def _past_zeros(packed: memoryview, at: int) -> int:
    """Where the next byte other than zero stands. Looks at the padding only, never at the rest."""
    while at < len(packed):
        block = bytes(packed[at : at + 4096])
        if rest := block.lstrip(b"\0"):
            return at + len(block) - len(rest)
        at += len(block)
    return at


def _streams(
    new: Callable[[], Any], packed: memoryview, cap: int, step: int, most: int, out: bytearray
) -> str | None:
    """Unpack into `out` until it holds `cap` bytes, `step` bytes of input at a time: up to `most`
    streams that follow each other, as every unpacker does. The limit that ended it, if any."""
    at, count = 0, 0
    while at < len(packed) and len(out) < cap:
        if count and packed[at] == 0:  # padding between two streams
            at = _past_zeros(packed, at)
        if count and (packed[at : at + 2] != packed[:2] or most == 1):
            return None  # not another stream: whatever stands behind the last one is ignored
        if count == most:
            return "entries"
        unpacker = new()
        count += 1
        while at < len(packed) and len(out) < cap and not unpacker.eof:
            chunk: Any = packed[at : at + step]
            at += len(chunk)
            while len(out) < cap and not unpacker.eof:
                piece = unpacker.decompress(chunk, cap - len(out))
                out += piece
                chunk = getattr(unpacker, "unconsumed_tail", b"")
                if not chunk and (not piece or getattr(unpacker, "needs_input", True)):
                    break
        if not unpacker.eof:
            return None if len(out) >= cap else "bad_archive"  # cut off
        at -= len(unpacker.unused_data)
    return None


def _unpack(
    new: Callable[[], Any], packed: memoryview, cap: int, st: _State, most: int = 1
) -> bytes:
    """At most `cap` bytes. A damaged stream gives what comes out before the damage."""
    out = bytearray()
    try:
        limit = _streams(new, packed, cap, 1 << 16, most, out)
    except _DAMAGED:
        limit = "bad_archive"
        if st.repairs:
            st.repairs -= 1
            out.clear()
            with suppress(*_DAMAGED):
                _streams(new, packed, cap, 1 if len(packed) <= 1 << 16 else 1024, most, out)
    if limit:
        st.limits.add(limit)
    return bytes(out)


def _read_entry(
    zf: zipfile.ZipFile, data: bytes, info: zipfile.ZipInfo, cap: int, st: _State
) -> bytes:
    """Up to `cap` bytes of a zip entry. Its own header may give another name, flags or checksum
    than the directory: that stops Python, but not the programs people unpack with."""
    at = info.header_offset
    head = data[at : at + 30] if at >= 0 else b""
    start = at + 30 + int.from_bytes(head[26:28], "little") + int.from_bytes(head[28:30], "little")
    packed = memoryview(data)[start : start + info.compress_size]
    if head[:4] == b"PK\x03\x04" and info.compress_type == zipfile.ZIP_STORED:
        return bytes(packed[:cap])
    if head[:4] == b"PK\x03\x04" and info.compress_type == zipfile.ZIP_DEFLATED:
        return _unpack(lambda: zlib.decompressobj(-15), packed, cap, st)
    # LZMA: two bytes of version, two of length, one of settings, then the memory it asks for
    asks = int.from_bytes(packed[5:9], "little") if info.compress_type == zipfile.ZIP_LZMA else 0
    if asks > MAX_UNPACK_MEMORY:
        st.limits.add("bad_archive")
        return b""
    try:
        with zf.open(info) as f:
            return bytes(f.read(cap))
    except (MemoryError, RecursionError):
        raise
    except Exception:  # noqa: BLE001  (an unknown method, a wrong header, damaged data)
        st.limits.add("bad_archive")
        return b""


def _open_nested(st: _State, depth: int, size: int, read: Callable[[int], bytes]) -> None:
    if depth + 1 > MAX_ARCHIVE_DEPTH:
        st.limits.add("depth")
        return
    if size > MAX_NESTED_BYTES or size > st.left:
        st.limits.add("nested_size")
        return
    inner = read(MAX_NESTED_BYTES + 1)
    if len(inner) > MAX_NESTED_BYTES:
        st.limits.add("nested_size")
        return
    st.nested += 1
    _walk(inner, depth + 1, st)


def _part_name(name: str) -> str:
    return name.replace("\\", "/").lower().lstrip("/")


def _rank(info: zipfile.ZipInfo) -> int:
    if _PACKAGE.match(_part_name(info.filename)):
        return 0
    return 1 if _pieces(info.filename)[-1] in _FIRST else 2


def _zip(data: bytes, depth: int, st: _State) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (MemoryError, RecursionError):
        raise
    except Exception:  # noqa: BLE001
        st.limits.add("bad_archive")
        return

    def read(info: zipfile.ZipInfo, cap: int) -> bytes:
        body = _read_entry(zf, data, info, cap, st)
        st.charge(len(body))
        return body

    with zf:
        infos = sorted(zf.infolist(), key=_rank)
        if len(infos) > MAX_ENTRIES:
            st.limits.add("entries")
            infos = infos[:MAX_ENTRIES]
        _office_facts(infos, lambda info, cap: _read_entry(zf, data, info, cap, st), st)
        for info in infos:
            if st.spent:
                break
            encrypted = bool(info.flag_bits & 0x1)
            st.entry(info.filename, info.file_size, info.compress_size, encrypted)
            if info.is_dir() or encrypted or not (info.file_size or info.compress_size):
                continue
            whole = info.file_size <= MAX_MEMBER_BYTES
            body = read(info, MAX_MEMBER_BYTES + 1 if whole else MAX_SNIFF)
            magic = st.sniff(body)
            if magic in _ARCHIVES:
                _open_nested(st, depth, info.file_size, partial(read, info))
            elif whole and body and len(body) <= MAX_MEMBER_BYTES and not st.spent:
                st.member(info.filename, body, magic)


def _resolved(rels: str, target: str) -> str:
    """The part a relationship points to. `rels` is the part it stands in: xl/_rels/book.xml.rels"""
    folder = "" if target.startswith(("/", "\\")) else rels.rpartition("_rels/")[0]
    return _part_name(posixpath.normpath(folder + target.replace("\\", "/")))


class _Fields:
    """Does a part hold a DDE field? The text of one field can be spread over many runs."""

    def __init__(self) -> None:
        self.dde = False
        self.inside = False
        self.text = ""

    def start(self, name: str, attrs: dict[str, str]) -> None:
        self.inside = name == "instrText"
        if name == "fldChar":
            self.end_field()
        elif name == "fldSimple":
            self.dde = self.dde or bool(_DDE_FIELD.match(attrs.get("instr", "").lstrip()))
        elif name == "ddeLink":  # a workbook's external link
            self.dde = True

    def data(self, text: str) -> None:
        if self.inside and len(self.text) < 20:
            self.text = (self.text + text).lstrip()[:20]

    def end_field(self) -> None:
        self.dde = self.dde or bool(_DDE_FIELD.match(self.text))
        self.text = ""


def _office_facts(
    infos: list[zipfile.ZipInfo], read: Callable[[zipfile.ZipInfo, int], bytes], st: _State
) -> None:
    """A zip that is really an Office document: does it carry a macro project, a template or object
    fetched from the Internet, or a DDE field? Read from the package structure, never opened."""
    parts = [(_part_name(i.filename), i) for i in infos]
    if not any(name == "[content_types].xml" for name, _ in parts):
        return
    st.office = next(
        (kind for root, kind in _OFFICE_ROOTS if any(n.startswith(root) for n, _ in parts)), "other"
    )
    st.vba_project = any(n.endswith("vbaproject.bin") for n, _ in parts)

    def part(info: zipfile.ZipInfo) -> bytes:
        cap = min(MAX_PACKAGE_PART, st.package_left)
        body = read(info, cap + 1) if cap > 0 else b""
        if cap <= 0 or len(body) > cap:
            st.limits.add("members")
        st.package_left -= len(body)
        return body

    # what is linked from the main part comes first: that is where a template or a macro sheet is
    rels = sorted((p for p in parts if p[0].endswith(".rels")), key=lambda p: not _MAIN.match(p[0]))
    linked: dict[str, dict[str, str]] = {}  # by the part that links: relationship id -> part
    for name, info in rels:
        ids = linked.setdefault(name.replace("_rels/", "").removesuffix(".rels"), {})
        for attrs in _elements(part(info), "Relationship"):
            _relationship(name, attrs, ids, st)
    for name, info in parts:
        if _FIELD_PARTS.match(name):
            body, fields = part(info), _Fields()
            xlmscan.read_xml(body, fields.start, None, fields.data)
            fields.end_field()
            st.dde = st.dde or fields.dde or bool(_DDE.search(body))
        elif name == "xl/workbook.xml":
            _workbook(part(info), linked.get(name, {}), st)


_MAIN = re.compile(r"(?:_rels/|word/_rels/(?:settings|document)|xl/_rels/workbook)\.")


def _elements(body: bytes, *names: str) -> list[dict[str, str]]:
    """The attributes of the elements with these names, and the name itself under ""."""
    found: list[dict[str, str]] = []

    def start(name: str, attrs: dict[str, str]) -> None:
        if name in names:
            found.append({**attrs, "": name})

    xlmscan.read_xml(body, start)
    return found


def _relationship(rels: str, attrs: dict[str, str], ids: dict[str, str], st: _State) -> None:
    kind = attrs.get("Type", "").rpartition("/")[2].lower()
    target = attrs.get("Target", "")
    if attrs.get("TargetMode", "").lower() != "external":
        ids[attrs.get("Id", "")] = place = _resolved(rels, target)
        st.vba_project = st.vba_project or kind == "vbaproject"
        if kind in ("xlmacrosheet", "xlintlmacrosheet"):
            st.xlm_sheets.add(place)
        return
    web = _WEB.match(target)
    if web is None or kind not in _EXTERNAL_TYPES:
        return
    url = (web[2].partition("!")[0] if web[1] else web[2])[:MAX_URI_CHARS]
    if kind == "attachedtemplate":
        st.remote_template = True
        st.external_refs.insert(0, url)
    else:
        st.external_refs.append(url)
    del st.external_refs[20:]


def _workbook(body: bytes, ids: dict[str, str], st: _State) -> None:
    """Does the workbook run its Excel 4.0 macros on opening (an Auto_Open name), and which macro
    sheets does it hide? So a macro sheet can be reported as hidden when it is scanned."""
    for attrs in _elements(body, "sheet", "definedName"):
        if attrs[""] == "definedName":
            name = attrs.get("name", "").lower().removeprefix("_xlnm.")
            st.xlm_auto = st.xlm_auto or name.startswith("auto_open")
        elif attrs.get("state", "").lower() in ("hidden", "veryhidden") and attrs.get("id") in ids:
            st.xlm_hidden.add(ids[attrs["id"]])


def _tar(data: bytes, depth: int, st: _State) -> None:
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:")  # noqa: SIM115
    except (MemoryError, RecursionError):
        raise
    except Exception:  # noqa: BLE001
        st.limits.add("bad_archive")
        return
    with tf:
        try:
            for i, member in enumerate(tf):
                if st.spent:
                    break
                if i >= MAX_ENTRIES:
                    st.limits.add("entries")
                    break
                st.entry(member.name, member.size, None, False)
                if (member.issym() or member.islnk()) and member.linkname:
                    target = _SPLIT.split(member.linkname[:MAX_NAME_CHARS])
                    if ".." in target or member.linkname.startswith(("/", "\\")):
                        st.traversal += 1
                if not member.isfile() or member.size == 0:
                    continue
                stream = tf.extractfile(member)
                head = _safe_read(st, stream, MAX_SNIFF) if stream else b""
                magic = st.sniff(head)
                if magic in _ARCHIVES:
                    stream = tf.extractfile(member)
                    _open_nested(st, depth, member.size, partial(_safe_read, st, stream))
                elif member.size <= MAX_MEMBER_BYTES and not st.spent:
                    again = tf.extractfile(member)
                    body = _safe_read(st, again, MAX_MEMBER_BYTES + 1) if again else b""
                    if len(body) <= MAX_MEMBER_BYTES:
                        st.member(member.name, body, magic)
        except (MemoryError, RecursionError):
            raise
        except Exception:  # noqa: BLE001  (truncated or corrupt tar)
            st.limits.add("bad_archive")


_STREAMS: dict[str, Callable[[], Any]] = {
    "gz": lambda: zlib.decompressobj(31),
    "bz2": bz2.BZ2Decompressor,
    "xz": lambda: lzma.LZMADecompressor(memlimit=MAX_UNPACK_MEMORY),
}


def _decompress(data: bytes, magic: str, st: _State) -> bytes:
    """At most the remaining budget; more than that is a bomb and is reported, not read."""
    cap = max(st.left, 0)
    out = _unpack(_STREAMS[magic], memoryview(data), cap + 1, st, MAX_STREAMS)
    if len(out) > cap:
        st.limits.add("decompressed_bytes")
        out = out[:cap]
    st.charge(len(out))
    return out


def is_padded_zip(data: bytes) -> bool:
    """A zip behind other bytes: the directory at its end is what programs read. A browser extension
    package is one by design, and is left as it is."""
    return (
        b"PK\x05\x06" in data[-66_000:]
        and data[:4] != b"Cr24"
        and zipfile.is_zipfile(io.BytesIO(data))
    )


def _walk(data: bytes, depth: int, st: _State) -> None:
    st.depth = max(st.depth, depth)
    magic: str | None = detect_magic(data[:600])
    if magic is None and is_padded_zip(data):
        magic = "zip"
    if magic == "zip":
        _zip(data, depth, st)
    elif magic == "tar":
        _tar(data, depth, st)
    elif magic in ("gz", "bz2", "xz"):
        inner = _decompress(data, magic, st)
        if inner:
            inner_magic = detect_magic(inner[:600])
            if inner_magic == "tar":
                _tar(inner, depth, st)
            else:
                st.entry("(stream)", len(inner), len(data), False)
                st.sniff(inner[:MAX_SNIFF])
                if inner_magic not in _ARCHIVES and len(inner) <= MAX_MEMBER_BYTES:
                    st.member("(stream)", inner, inner_magic)
                if inner_magic in _ARCHIVES:
                    if depth + 1 > MAX_ARCHIVE_DEPTH:
                        st.limits.add("depth")
                    else:
                        st.nested += 1
                        _walk(inner, depth + 1, st)
    else:
        st.limits.add("bad_archive")


def scan_archive(data: bytes) -> dict[str, Any]:
    st = _State()
    fmt = detect_magic(data[:600])
    try:
        _walk(data, 0, st)
    except (MemoryError, RecursionError):  # keep what was found so far
        st.limits.add("bad_archive")
    return {
        "kind": "archive",
        "format": fmt if fmt in _ARCHIVES else "zip",
        "entries": st.entries,
        "total_size": st.total,
        "ratio": round(st.ratio, 1),
        "encrypted": st.encrypted,
        "traversal": st.traversal,
        "nested": st.nested,
        "depth": st.depth,
        "exts": dict(sorted(st.exts.items())),
        "magics": dict(sorted(st.magics.items())),
        "double_pairs": st.pairs,
        "limits": sorted(st.limits),
        "office": st.office,
        "vba_project": st.vba_project,
        "remote_template": st.remote_template,
        "dde": st.dde,
        "external_refs": st.external_refs,
        "members": st.members,
    }

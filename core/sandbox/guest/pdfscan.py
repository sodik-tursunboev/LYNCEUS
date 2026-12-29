"""PDF triage with qpdf (through pikepdf). Runs inside the sandbox on hostile input.

It reports which active-content and link features exist, never what they would do when opened:
nothing is rendered, executed, saved or fetched, and of the streams only the contents of the first
pages are decoded, for the links in their text and within a limit. A document the library cannot
read is reported as such (`parse`), not guessed about.
"""

import base64
import io
import itertools
import re
import zlib
from collections.abc import Iterator
from typing import Any

from limits import MAX_PDF_OBJECTS, MAX_PDF_URIS, MAX_URI_CHARS

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_RICH = {"/RichMedia", "/Flash", "/3D", "/Movie", "/Sound", "/Screen"}


def _text(value: Any) -> str:
    return _CONTROL.sub("", str(value)).strip()[:MAX_URI_CHARS]


_MAX_NODES = 2000  # direct dictionaries and arrays examined inside one object
_MAX_NEST = 8


def _nodes(root: Any, limits: set[str], pikepdf: Any) -> Iterator[Any]:
    """The object plus the direct dictionaries and arrays nested in it (references are not
    followed: every indirect object is visited on its own)."""
    stack = [(root, 0)]
    seen = 0
    while stack and seen < _MAX_NODES:
        node, depth = stack.pop()
        seen += 1
        yield node
        if depth >= _MAX_NEST:
            continue
        if isinstance(node, (pikepdf.Dictionary, pikepdf.Stream)):
            children = [node[key] for key in node]
        elif isinstance(node, pikepdf.Array):
            children = list(node)
        else:
            continue
        stack += [
            (c, depth + 1)
            for c in children
            if isinstance(c, (pikepdf.Dictionary, pikepdf.Array)) and not c.is_indirect
        ]
    if stack:
        limits.add("objects")


def _object(obj: Any, out: dict[str, Any], uris: dict[str, None], pikepdf: Any) -> None:
    if not isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
        return
    keys = set(obj.keys())
    action = _text(obj["/S"]) if "/S" in keys else ""
    kind = _text(obj["/Type"]) if "/Type" in keys else ""
    if action == "/JavaScript" or "/JS" in keys:
        out["javascript"] += 1
    if action == "/Launch":
        out["launch"] += 1
    if action == "/SubmitForm":
        out["submit_form"] += 1
    if action == "/URI" and "/URI" in keys:
        uri = _text(obj["/URI"])
        if uri and (uri in uris or len(uris) < MAX_PDF_URIS):
            uris[uri] = None
        elif uri:
            out["limits"].add("uris")
    if kind == "/EmbeddedFile":
        out["embedded_files"] += 1
    if kind == "/Catalog":
        out["open_action"] = out["open_action"] or "/OpenAction" in keys
        out["additional_actions"] = out["additional_actions"] or "/AA" in keys
        if "/AcroForm" in keys:
            out["forms"] = True
            form = obj["/AcroForm"]
            if isinstance(form, pikepdf.Dictionary) and "/XFA" in form:
                out["xfa"] = True
    if "/Subtype" in keys and _text(obj["/Subtype"]) in _RICH:
        out["rich_media"] += 1


_TEXT_PAGES = 30  # pages whose text is read for written-out links
_TEXT_STREAM = 2 * 1024 * 1024  # a page's stored content stream larger than this is skipped
_TEXT_EXPANDED = 8 * 1024 * 1024  # all page contents read, once they are unpacked
_TEXT_CHARS = 200_000  # characters of page text read in all
_SHOW_TEXT = "Tj TJ ' \""  # the operators that put text on a page


def _unpacked_size(stream: Any, cap: int, pikepdf: Any) -> int:
    """How large a page's content is once unpacked, or more than `cap`: half a megabyte can hold
    gigabytes, and the PDF library would unpack all of it."""
    stored = stream.get("/Filter", None)
    names = [stored] if isinstance(stored, pikepdf.Name) else list(stored or [])
    data = bytes(stream.read_raw_bytes())
    for name in map(str, names):
        if name in ("/ASCII85Decode", "/A85"):
            data = base64.a85decode(data.strip().removeprefix(b"<~").removesuffix(b"~>"))
        elif name in ("/ASCIIHexDecode", "/AHx"):
            data = bytes.fromhex(data.split(b">")[0].decode("ascii"))
        elif name in ("/FlateDecode", "/Fl"):
            data = zlib.decompressobj().decompress(data, cap + 1)
        else:  # LZW, run lengths: rare, and only read where they cannot grow much
            return cap + 1 if len(data) > 8192 else cap // 8
    return len(data)


def _text_links(pdf: Any, uris: dict[str, None], out: dict[str, Any], pikepdf: Any) -> None:
    """Links written out in the page text (H1 C4): readers turn `https://...` text into a link, so
    a lure needs no link annotation. Only text in simple encodings is readable this way; a font with
    its own encoding gives no text here, which is a miss, never a false link. Pages that cannot be
    read are counted as broken, like objects."""
    import textscan

    chars, left = 0, _TEXT_EXPANDED
    text: list[str] = []
    for page in itertools.islice(pdf.pages, _TEXT_PAGES):
        try:
            stored = page.obj.get("/Contents")
            items = stored if isinstance(stored, pikepdf.Array) else [stored]
            if sum(int(s.get("/Length", 0)) for s in items if s is not None) > _TEXT_STREAM:
                continue
            size = sum(_unpacked_size(s, left, pikepdf) for s in items if s is not None)
            if size > left:
                out["limits"].add("page_tree")
                continue
            left -= size
            for operands, _op in pikepdf.parse_content_stream(page, _SHOW_TEXT):
                for value in operands:
                    parts = value if isinstance(value, pikepdf.Array) else [value]
                    for item in parts:
                        if isinstance(item, pikepdf.String):
                            piece = bytes(item).decode("latin-1")
                            text.append(piece)
                            chars += len(piece)
                text.append(" ")
                if chars > _TEXT_CHARS:
                    break
        except (MemoryError, RecursionError):
            raise
        except Exception:  # noqa: BLE001  (one unreadable page does not end the scan)
            out["limits"].add("broken_objects")
        if chars > _TEXT_CHARS:
            break
    found, cut = textscan.find_urls("".join(text)[:_TEXT_CHARS], MAX_PDF_URIS, MAX_URI_CHARS)
    if cut:
        out["limits"].add("uris")
    for url in found:
        if url in uris:
            continue
        if len(uris) >= MAX_PDF_URIS:
            out["limits"].add("uris")
            break
        uris[url] = None


def scan_pdf(data: bytes) -> dict[str, Any]:
    import pikepdf

    out: dict[str, Any] = {
        "kind": "pdf", "parse": "ok", "encrypted": False, "pages": 0, "objects": 0,
        "javascript": 0, "launch": 0, "submit_form": 0, "embedded_files": 0, "rich_media": 0,
        "open_action": False, "additional_actions": False, "forms": False, "xfa": False,
        "uris": [], "limits": set(),
    }  # fmt: skip
    try:
        pdf = pikepdf.open(io.BytesIO(data), suppress_warnings=True)
    except pikepdf.PasswordError:
        out.update(parse="encrypted", encrypted=True, limits=[])
        return out
    except (MemoryError, RecursionError):
        raise
    except Exception:  # noqa: BLE001  (qpdf could not make sense of it)
        out.update(parse="failed", limits=[])
        return out
    uris: dict[str, None] = {}
    with pdf:
        out["encrypted"] = bool(pdf.is_encrypted)
        total = len(pdf.objects)
        out["objects"] = min(total, 10_000_000)
        if total > MAX_PDF_OBJECTS:
            out["limits"].add("objects")
        for obj in itertools.islice(pdf.objects, MAX_PDF_OBJECTS):
            try:
                for node in _nodes(obj, out["limits"], pikepdf):
                    _object(node, out, uris, pikepdf)
            except (MemoryError, RecursionError):
                raise
            except Exception:  # noqa: BLE001  (one broken object does not end the scan)
                out["limits"].add("broken_objects")
        try:
            out["pages"] = min(len(pdf.pages), 10_000_000)
        except Exception:  # noqa: BLE001
            out["limits"].add("page_tree")
        try:
            _text_links(pdf, uris, out, pikepdf)
        except MemoryError:  # what the objects showed counts all the same
            out["limits"].add("page_tree")
    out["uris"] = list(uris)
    out["limits"] = sorted(out["limits"])
    return out

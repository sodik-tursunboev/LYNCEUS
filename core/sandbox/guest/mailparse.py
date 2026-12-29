"""MIME message scanner. Standard library only; runs inside the sandbox on hostile input.

It extracts facts and never judges them: the host applies the rules. Nothing is executed, written
or fetched. Every cap in `limits.py` is reported in `limits_hit` instead of failing the scan, and
the walk is iterative so a deeply nested message cannot exhaust the stack.
"""

import codecs
import email.message
import email.policy
import hashlib
import re
from email.header import decode_header, make_header
from email.parser import BytesParser
from email.utils import getaddresses
from typing import Any

import htmlscan
import textscan
from filetype import detect_magic
from limits import (
    MAX_ADDRS,
    MAX_CHARSET,
    MAX_DECODED_TOTAL,
    MAX_DEFECTS,
    MAX_DEPTH,
    MAX_EXCERPT,
    MAX_FILENAME,
    MAX_HEADER_CHARS,
    MAX_HEADERS,
    MAX_HTML_CHARS,
    MAX_LINK_URL,
    MAX_PART_BYTES,
    MAX_PARTS,
    MAX_SUBJECT,
)

_BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_AUTH = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
# ... and one that stands where a result belongs: first, or right after a ";"
_AUTH_ENTRY = re.compile(r"(?:^|;)\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_AUTH_RESULTS = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy"}
# Python's own encodings, which no mail client knows (compared by the codec's own name, because
# Python also accepts "unicode escape" and "idna-")
_BAD_CODECS = {"unicode_escape", "raw_unicode_escape", "idna", "punycode", "undefined"}
_ASCII = bytes(range(128))
_HTML_TYPES = {"text/html", "application/xhtml+xml"}
_PAGE_NAME = re.compile(r"\.(?:x?html?|shtml?|xht)$", re.I)


def _words(value: str) -> str:
    try:
        return str(make_header(decode_header(value)))
    except Exception:  # noqa: BLE001
        return value


def _headers(msg: Any, name: str) -> list[str]:
    return [str(v)[:MAX_HEADER_CHARS] for v in (msg.get_all(name) or [])][:MAX_ADDRS]


def _addresses(values: list[str]) -> list[dict[str, str]]:
    """Names and addresses. A name whose address cannot be read is still what the reader sees: it is
    kept, without an address, after the ones that have one."""
    found = getaddresses(values)
    if not any(name or addr for name, addr in found):  # malformed: take the names, trust no address
        found = [(name, "") for name, _ in getaddresses(values, strict=False)]
    out, bare = [], []
    for display, addr in found[:MAX_ADDRS]:
        addr = addr.strip()
        if "@" in addr:
            domain = addr.rpartition("@")[2].strip(" >").lower()
            out.append({"name": _words(display)[:200], "addr": addr[:320], "domain": domain[:255]})
        elif name := _words(display or addr)[:200]:
            bare.append({"name": name, "addr": "", "domain": ""})
    return out + bare


def _auth(msg: Any) -> dict[str, Any]:
    """The topmost Authentication-Results header: whoever added it, which we cannot verify."""
    values = _headers(msg, "Authentication-Results")
    auth: dict[str, Any] = {
        "spf": None,
        "dkim": None,
        "dmarc": None,
        "authserv": None,
        "count": len(values),
    }
    if values:
        auth["authserv"] = values[0].split(";", 1)[0].strip()[:255] or None
        # The header repeats the MAIL FROM address, which the sender chose and which may read
        # "dmarc=pass@...". So results in their proper place count first, and a DMARC failure (there
        # is one DMARC result) counts wherever it stands.
        entries = _AUTH_ENTRY.findall(_QUOTED.sub("", values[0]))
        for method, result in entries + _AUTH.findall(values[0]):
            failed = method.lower() == "dmarc" and result.lower() == "fail"
            if auth[method.lower()] is None or failed:
                auth[method.lower()] = (
                    result.lower() if result.lower() in _AUTH_RESULTS else "unknown"
                )
    return auth


def _filename(node: Any) -> tuple[str | None, list[str]]:
    flags: list[str] = []
    try:
        raw = node.get_filename()
    except Exception:  # noqa: BLE001
        raw = None
    if not raw:
        return None, flags
    name = str(raw)
    if len(name) > MAX_HEADER_CHARS:  # both ends: the extension is at the far one
        name = name[: MAX_HEADER_CHARS // 2] + name[-MAX_HEADER_CHARS // 2 :]
    name = _words(name)
    if _BIDI.search(name):
        flags.append("bidi_filename")
        name = _BIDI.sub("?", name)
    if _CONTROL.search(name):
        flags.append("control_chars_in_filename")
        name = _CONTROL.sub("?", name)
    if "/" in name or "\\" in name:
        flags.append("path_in_filename")
        name = re.split(r"[\\/]", name.rstrip("\\/ "))[-1]
    name = name.rstrip(". ")  # Windows drops these when it saves the file: "a.js." runs as a.js
    if len(name) > MAX_FILENAME:
        flags.append("long_filename")
        dot = name.rfind(".", -MAX_FILENAME // 2)
        end = name[dot:] if dot >= 0 else ""  # the extension decides what the file does: keep it
        name = name[: MAX_FILENAME - len(end)] + end
    return name or None, flags


def _keeps_ascii(codec: str) -> bool:
    try:
        return _ASCII.decode(codec) == _ASCII.decode("ascii")
    except ValueError:
        return False


def _texts(data: bytes, charset: str | None) -> list[str]:
    """The text as a mail client may show it. A charset that changes plain ASCII (UTF-16, UTF-7,
    EBCDIC ...) is read both ways, declared and as UTF-8: a client that does not know it shows the
    bytes as they are, so the name of a charset cannot hide a link from the scan."""
    plain = data.decode("utf-8", errors="replace")
    try:
        codec = codecs.lookup(charset or "utf-8").name.replace("-", "_")
        if codec in _BAD_CODECS:
            return [plain]
        declared = data.decode(codec, errors="replace")
    except (LookupError, ValueError):  # not a charset at all
        return [plain]
    return [declared] if declared == plain or _keeps_ascii(codec) else [declared, plain]


def _charset(node: Any) -> str | None:
    return (node.get_content_charset() or "")[:MAX_CHARSET] or None


def _disposition(node: Any) -> str | None:
    """A word that is neither inline nor attachment counts as attachment (RFC 2183, 2.8)."""
    value = node.get_content_disposition()
    return value if value in ("inline", None) else "attachment"


def _message_headers(msg: Any, hit: set[str]) -> dict[str, Any]:
    if len(msg.keys()) > MAX_HEADERS:
        hit.add("headers")
    subject = _words(_headers(msg, "Subject")[0]) if msg.get_all("Subject") else ""
    to_count = len(getaddresses(_headers(msg, "To") + _headers(msg, "Cc")))
    return {
        "from": _addresses(_headers(msg, "From")),
        "from_count": min(len(msg.get_all("From") or []), 1000),
        "reply_to": _addresses(_headers(msg, "Reply-To")),
        "return_path": _addresses(_headers(msg, "Return-Path")),
        "sender": _addresses(_headers(msg, "Sender")),
        "recipient_count": min(to_count, 1000),
        "subject": subject[:MAX_SUBJECT],
        "received_count": min(len(msg.get_all("Received") or []), 1000),
        "auth": _auth(msg),
        "list_unsubscribe": bool(msg.get("List-Unsubscribe")),
        "date_present": bool(msg.get("Date")),
    }


class _PartsLimit(Exception):  # noqa: N818  (not an error: enough was read)
    def __init__(self, root: "_Node") -> None:
        super().__init__()
        self.root = root


class _Node(email.message.Message):
    """A part that knows how deep it sits. Below MAX_DEPTH it is one block of bytes to the parser:
    reading every line against hundreds of open boundaries takes minutes, and running out of stack
    would lose the whole message, the parts above included. Past MAX_PARTS the parser stops: ten
    megabytes of empty parts would otherwise fill the memory before the scan looks at one."""

    depth = 0
    count = 0  # parts below the root, kept on the root
    root: "_Node"

    def attach(self, payload: Any) -> None:
        root = self if self.depth == 0 else self.root
        payload.depth, payload.root = self.depth + 1, root
        super().attach(payload)
        root.count += 1
        if root.count > MAX_PARTS:
            raise _PartsLimit(root)

    def get_content_type(self) -> str:
        deep = self.depth > MAX_DEPTH
        return "application/octet-stream" if deep else str(super().get_content_type())


class _Policy(email.policy.Compat32):
    """Headers in plain UTF-8 (RFC 6532) are read as mail programs show them. Python replaces every
    such byte, and with them the letters of a brand or a mark that reverses a file name."""

    def header_fetch_parse(self, name: str, value: str) -> str:
        return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _parse(raw: bytes) -> Any:
    try:
        return BytesParser(_Node, policy=_Policy()).parsebytes(raw)
    except _PartsLimit as limit:
        return limit.root


_PATH = re.compile(r"^1(?:\.[1-9][0-9]{0,3}){0,20}$")


def part_bytes(raw: bytes, path: str) -> bytes | None:
    """The decoded bytes of one leaf part, addressed by the paths `scan` reports (None: no such)."""
    if not _PATH.match(path):
        return None
    node: Any = _parse(raw)
    for index in (int(i) for i in path.split(".")[1:]):
        children = node.get_payload()
        if not node.is_multipart() or not isinstance(children, list) or index > len(children):
            return None
        node = children[index - 1]
    if node.is_multipart():
        return None
    try:
        data = node.get_payload(decode=True)
    except Exception:  # noqa: BLE001
        return b""
    return data[:MAX_PART_BYTES] if isinstance(data, bytes) else b""


def scan(raw: bytes) -> dict[str, Any]:
    hit: set[str] = set()
    defects: set[str] = set()
    try:
        msg = _parse(raw)
    except RecursionError:
        return {"error": "mime_too_deep"}
    budget = htmlscan.Budget()
    parts: list[dict[str, Any]] = []
    decoded_total = 0
    visited = 0
    stack: list[tuple[Any, str, int]] = [(msg, "1", 0)]
    while stack:
        node, path, depth = stack.pop()
        visited += 1
        if visited > MAX_PARTS:
            hit.add("parts")
            break
        defects.update(type(d).__name__ for d in node.defects)
        if depth > MAX_DEPTH:
            hit.add("depth")
            continue
        if node.is_multipart():
            children = node.get_payload()
            if isinstance(children, list):
                for i in range(len(children), 0, -1):
                    stack.append((children[i - 1], f"{path}.{i}", depth + 1))
            continue

        ctype = node.get_content_type()
        disposition = _disposition(node)
        filename, flags = _filename(node)
        attachment = (
            disposition == "attachment"
            or bool(filename)
            or node.get_content_maintype() not in ("text", "multipart", "message")
        )
        try:
            data = node.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001
            data, flags = b"", [*flags, "decode_error"]
        if not isinstance(data, bytes):
            data = b""
        if len(data) > MAX_PART_BYTES:
            hit.add("part_bytes")
            data = data[:MAX_PART_BYTES]
        decoded_total += len(data)
        if decoded_total > MAX_DECODED_TOTAL:
            hit.add("decoded_bytes")
            data = b""
        magic = detect_magic(data)

        active: list[str] = []
        page_name = _PAGE_NAME.search(filename or "")  # opens in the browser, whatever it holds
        if ctype in _HTML_TYPES or magic in ("html", "svg") or page_name:
            for text in _texts(data, node.get_content_charset()):
                if len(text) > MAX_HTML_CHARS:
                    hit.add("part_bytes")
                page = text[:MAX_HTML_CHARS]
                htmlscan.scan_html(page, path, budget)
                if magic == "svg" or ctype == "image/svg+xml":
                    active += (a for a in htmlscan.svg_active(page) if a not in active)  # H1 C2
        elif ctype == "text/plain":
            for text in _texts(data, node.get_content_charset()):
                urls, cut = textscan.find_urls(text, 200, MAX_LINK_URL)
                for url in urls:
                    budget.add_link(path, "text", url, [])
                if cut:
                    hit.add("text_urls")
                budget.add_text(" ".join(text[:MAX_EXCERPT].split()))

        parts.append(
            {
                "path": path,
                "ctype": ctype[:100],
                "charset": _charset(node),
                "disposition": disposition,
                "filename": filename,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "magic": magic,
                "attachment": attachment,
                "flags": flags,
                "active": active,
            }
        )
    headers = _message_headers(msg, hit)  # before limits_hit: it can add "headers" to it
    return {
        "v": 1,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "limits_hit": sorted(hit | budget.hit),
        "defects": sorted(defects)[:MAX_DEFECTS],
        "headers": headers,
        "parts": parts,
        "links": budget.links,
        "base": budget.base,
        "html": budget.stats,
        "excerpt": " ".join(budget.excerpt)[:MAX_EXCERPT],
    }

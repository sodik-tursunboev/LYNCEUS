"""Excel 4.0 (XLM) macro sheets stored as XML (xl/macrosheets/sheetN.xml in an .xlsm file). Standard
library only; runs INSIDE the sandbox on hostile input.

An XLM macro is not VBA: it is a column of formulas (=EXEC(...), =CALL("URLDownloadToFile", ...),
=FORMULA(...) that writes more formulas) that Excel runs from top to bottom, usually on a hidden
sheet, usually with its words spread over many cells and rebuilt with CHAR() and "&". Nothing is run
here: the few functions that build text (CHAR, &, CONCATENATE, MID, LEFT, RIGHT, UPPER, LOWER) and
cell references are evaluated, every other function call is only noted, and what the formulas spell
out is searched like any script.
"""

import re
from collections.abc import Callable
from typing import Any
from xml.parsers import expat

import contentscan
from limits import MAX_CONTENT_BYTES, MAX_CONTENT_CHARS, MAX_XML_TAGS

_REF = re.compile(r"[A-Z]{1,3}[0-9]{1,6}")
_TOKEN = re.compile(
    r"""\s*+(?:(?P<str>"(?:[^"]|"")*")|(?P<num>\d+(?:\.\d+)?)"""
    r"""|(?P<ref>\$?[A-Z]{1,3}\$?\d{1,6})(?![\w(])|(?P<name>[A-Za-z_][\w.]*)(?=\s*\()"""
    r"""|(?P<op>[&(),+]))"""
)
_MAX_CELLS = 20_000
_MAX_DEPTH = 40
_MAX_TEXT = (
    32_767  # characters a cell can hold in Excel; also what keeps A2=A1&A1, A3=A2&A2 ... small
)
_MAX_BUILT = 32 * 1024 * 1024  # characters joined for one sheet, all formulas together
# functions whose use is the finding, whatever they are given
_EXEC = {"EXEC", "RUN"}
_WRITERS = {"FORMULA", "FORMULA.FILL", "FORMULA.ARRAY", "SET.VALUE"}


def read_xml(
    data: bytes,
    start: Callable[[str, dict[str, str]], None],
    end: Callable[[str], None] | None = None,
    text: Callable[[str], None] | None = None,
) -> bool:
    """Read one XML part of an Office file with a real XML parser, so quotes, prefixes, character
    references and encodings are seen as Office sees them. Names come without their prefix. A
    document type declaration, which Office refuses too, ends the reading, so no entity is ever
    expanded. False: the part is damaged or cut, and only what came before that was read."""

    def refuse(*_: Any) -> None:
        raise ValueError("a document type declaration")

    def local(name: str) -> str:
        return name.rpartition(":")[2]

    tags = 0

    def opened(name: str, attrs: dict[str, str]) -> None:
        nonlocal tags
        tags += 1
        if tags > MAX_XML_TAGS:
            raise ValueError("too many elements")
        start(local(name), {local(k): v for k, v in attrs.items()})

    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = refuse
    parser.StartElementHandler = opened
    if end is not None:
        parser.EndElementHandler = lambda name: end(local(name))
    if text is not None:
        parser.CharacterDataHandler = text
    try:
        parser.Parse(data, True)
    except (expat.ExpatError, ValueError, LookupError):  # LookupError: an unknown encoding name
        return False
    return True


class _Cells:
    """The formulas and values of a sheet, by cell reference."""

    def __init__(self) -> None:
        self.formulas: dict[str, str] = {}
        self.values: dict[str, str] = {}
        self.ref = ""
        self.kind = ""  # inside a formula ("f") or a value ("v", "t")
        self.parts: list[str] = []
        self.count = 0
        self.full = False

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if name == "c":
            self.count += 1
            self.full = self.full or self.count > _MAX_CELLS
            ref = attrs.get("r", "")
            self.ref = ref if _REF.fullmatch(ref) and not self.full else ""
        elif name in ("f", "v", "t") and self.ref:
            self.kind, self.parts = name, []

    def text(self, data: str) -> None:
        if self.kind:
            self.parts.append(data)

    def end(self, name: str) -> None:
        if name == self.kind:
            where = self.formulas if name == "f" else self.values
            where.setdefault(self.ref, "".join(self.parts))
            self.kind = ""
        elif name == "c":
            self.ref = ""


def _read(data: bytes) -> tuple[_Cells, bool]:
    cells = _Cells()
    whole = read_xml(data[:MAX_CONTENT_BYTES], cells.start, cells.end, cells.text)
    return cells, whole and not cells.full


class _Sheet:
    def __init__(self, formulas: dict[str, str], values: dict[str, str]) -> None:
        self.formulas, self.values = formulas, values
        self.cache: dict[str, str] = {}
        self.calls: list[tuple[str, list[str]]] = []
        self.built: list[str] = []
        self.busy: set[str] = set()
        self.joined = 0  # characters copied while joining text
        self.kept = 0  # characters kept in calls and built

    def join(self, *parts: str) -> str:
        out = "".join(parts)[:_MAX_TEXT]
        self.joined += len(out)
        return out if self.joined <= _MAX_BUILT else ""

    @property
    def cut(self) -> bool:
        return self.joined > _MAX_BUILT or self.kept > MAX_CONTENT_CHARS

    def cell(self, ref: str, depth: int) -> str:
        ref = ref.replace("$", "")
        if ref in self.cache:
            return self.cache[ref]
        if ref in self.busy or depth > _MAX_DEPTH:
            return ""
        if ref not in self.formulas:
            return self.values.get(ref, "")
        self.busy.add(ref)
        try:
            out = self.run(self.formulas[ref], depth + 1)
        finally:
            self.busy.discard(ref)
        self.cache[ref] = out
        return out

    def run(self, text: str, depth: int) -> str:
        tokens: list[tuple[str, str]] = []
        pos = 0
        text = text.lstrip("= ")
        while pos < len(text) and len(tokens) < 4000:
            m = _TOKEN.match(text, pos)
            if not m or m.end() == pos:
                break
            pos = m.end()
            tokens.append((m.lastgroup or "", m.group(m.lastgroup or "")))
        i = 0

        def expr() -> str:
            nonlocal i
            value = term()
            while i < len(tokens) and tokens[i] in (("op", "&"), ("op", "+")):
                i += 1
                value = self.join(value, term())
            return value

        def term() -> str:
            nonlocal i
            if i >= len(tokens):
                return ""
            kind, val = tokens[i]
            i += 1
            if kind == "str":
                return val[1:-1].replace('""', '"')
            if kind == "num":
                return val
            if kind == "ref":
                return self.cell(val, depth)
            if (kind, val) == ("op", "("):
                inner = expr()
                if i < len(tokens) and tokens[i] == ("op", ")"):
                    i += 1
                return inner
            if kind == "name":
                i += 1  # the "("
                args: list[str] = []
                while i < len(tokens) and tokens[i] != ("op", ")"):
                    args.append(expr())
                    if i < len(tokens) and tokens[i] == ("op", ","):
                        i += 1
                if i < len(tokens):
                    i += 1
                return self.apply(val.upper(), args)
            return ""

        return expr()

    def apply(self, name: str, args: list[str]) -> str:
        try:
            if name == "CHAR":
                n = int(float(args[0]))
                return chr(n) if 0 < n < 256 else ""
            if name == "CONCATENATE":
                return self.join(*args)
            if name in ("UPPER", "LOWER"):
                return args[0].upper() if name == "UPPER" else args[0].lower()
            if name == "MID":
                start = int(float(args[1]))
                return args[0][start - 1 : start - 1 + int(float(args[2]))]
            if name == "LEFT":
                return args[0][: int(float(args[1])) if len(args) > 1 else 1]
            if name == "RIGHT":
                n = int(float(args[1])) if len(args) > 1 else 1
                return args[0][len(args[0]) - n :] if n > 0 else ""
        except (ValueError, IndexError):
            return ""
        self.kept += sum(map(len, args))
        if self.kept > MAX_CONTENT_CHARS:  # enough text to search; the call itself still counts
            args = []
        self.calls.append((name, args))
        self.built += [a for a in args if len(a) >= 4]
        return ""


def excerpt(data: bytes, limit: int = 6000) -> str:
    """The sheet's formulas, in order, with what they spell out, as plain text for a reader."""
    formulas = _read(data)[0].formulas
    lines = [f"{ref}: ={text[:300]}" for ref, text in list(formulas.items())[:150]]
    return "\n".join(lines)[:limit]


def scan_xlm_xml(data: bytes, auto: bool = False, hidden: bool = False) -> dict[str, Any]:
    """Scan one macro sheet. `auto`: the workbook has an Auto_Open name. `hidden`: it is hidden."""
    st = contentscan._State()  # noqa: SLF001
    cells, whole = _read(data)
    formulas = cells.formulas
    sheet = _Sheet(formulas, cells.values)
    st.truncated = not whole
    for ref in sorted(formulas, key=lambda r: (int(re.sub(r"\D", "", r)), r)):
        try:
            sheet.cell(ref, 0)
        except RecursionError:  # brackets nested by the hundred: this formula only is not read
            st.truncated = True
    st.truncated = st.truncated or sheet.cut
    st.add("xlm_macro")
    st.add("macro_code")
    if hidden:
        st.add("xlm_hidden")
    if auto:
        st.add("autoexec")
    names = {name for name, _ in sheet.calls}
    if names & _EXEC:
        st.add("exec_shell", sum(1 for n, _ in sheet.calls if n in _EXEC))
    if names & _WRITERS:  # formulas that write more formulas: code that rewrites itself
        st.add("execute_dynamic", sum(1 for n, _ in sheet.calls if n in _WRITERS))
    spelled = "\n".join(sheet.built + [a for _, args in sheet.calls for a in args])
    contentscan._scan_text(spelled + "\n" + "\n".join(formulas.values()), st, 0)  # noqa: SLF001
    if len(re.findall(r"(?i)\bchar\s*\(", " ".join(formulas.values()))) >= 15:
        st.add("macro_obfuscated_code")
    out: dict[str, Any] = contentscan.result(data, "xlm", st)
    return out

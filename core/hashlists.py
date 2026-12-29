"""Known-bad file hashes: exact matches against lists held on THIS machine (M8).

A file's hash is computed here, from the bytes the core already has, and looked up in plain text
lists in `<data dir>/hashes/`: one file per line (its SHA-256, SHA-1 or MD5, or several of them side
by side, any case; `#` starts a comment; a CSV export such as MalwareBazaar's works as it is).
Of a line only the first hashes count: the columns after them (reporter, file name, tags, imphash)
hold what whoever uploaded the sample wrote there, or a hash many clean files share.
Nothing is sent anywhere: this is a lookup in a set. A hit names the list it came from, so the
verdict can say what vouches for it. The harmless EICAR antivirus test file is built in so the whole
path can be tried safely.

An exact hash match is the one kind of evidence strong enough to call a file malicious on its own
(see `certain` in rules/email/scoring.toml): the same bytes were already judged malicious by someone
whose list you chose to load. A list is only as good as its source; an entry that is wrong makes a
wrong verdict, which is why every hit carries its list's name.
"""

import csv
import hashlib
import io
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import chain, dropwhile, islice, takewhile
from pathlib import Path

from rules.email import HashHit

_HASH = re.compile(r"[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32}")
_BETWEEN = re.compile(r"[\s;|:=]+")  # between the words of one cell, besides the comma of a CSV
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,40}$")
_ALGORITHM = {64: "sha256", 40: "sha1", 32: "md5"}
BUILTIN = "eicar-test-file"
_EICAR = {  # the 68-byte standard antivirus test string
    "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",  # pragma: allowlist secret  # noqa: E501
    "sha1": "3395856ce81f2b7382dee72602f798b642f14140",  # pragma: allowlist secret
    "md5": "44d88612fea8a8f36de82e1278abb02f",  # pragma: allowlist secret
}  # public hashes of a public test file, not secrets
MAX_LINES_PER_LIST = 5_000_000


def digests(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),  # noqa: S324  (a lookup key for lists, not security)
        "md5": hashlib.md5(data).hexdigest(),  # noqa: S324
    }


_EMPTY = frozenset(digests(b"").values())  # of a file with nothing in it: never known-bad


def _rows(lines: Iterable[str]) -> Iterator[list[str]]:
    """The rows of a list, read as CSV, so a line break inside a quoted name starts no new row."""
    reader = csv.reader(lines, skipinitialspace=True)
    while True:
        try:
            yield next(reader)
        except StopIteration:
            return
        except csv.Error:  # an endless cell: that row is not a hash, the next ones may be
            continue


def _listed(lines: Iterable[str]) -> Iterator[str]:
    """The hashes of the listed files, lowercase: of each row the first ones that stand side by
    side, one of each kind. A row of nothing but hashes counts in full."""
    for row in _rows(lines):
        if not row or row[0].lstrip("\ufeff \t").startswith("#"):
            continue
        words = [w.strip("\ufeff\"'`[]{}") for cell in row for w in _BETWEEN.split(cell)]
        words = [w for w in words if w]
        found = takewhile(_HASH.fullmatch, dropwhile(lambda w: not _HASH.fullmatch(w), words))
        hashes = [w.lower() for w in found]
        if len(hashes) < len(words):
            kinds = {len(h): h for h in reversed(hashes)}  # the first of each length
            hashes = [h for h in hashes if kinds[len(h)] == h]
        yield from (h for h in hashes if h not in _EMPTY)


def tokens(text: str) -> Iterable[str]:
    return _listed(io.StringIO(text, newline=""))


def _read(path: Path) -> Iterator[str]:
    """The hashes in a file. PowerShell's `>` and Notepad may have written it as UTF-16."""
    with path.open("rb") as raw:
        wide = raw.read(2) in (b"\xff\xfe", b"\xfe\xff")
    encoding = "utf-16" if wide else "utf-8-sig"
    with path.open(encoding=encoding, errors="replace", newline="") as handle:
        yield from _listed(islice(handle, MAX_LINES_PER_LIST))


@dataclass(frozen=True)
class ListInfo:
    name: str
    hashes: int


# when a list changed and its size, None if it must be read again; and the hashes on it
_Loaded = tuple[tuple[int, int] | None, frozenset[str]]


class HashStore:
    """Hash sets loaded from a folder of lists; a list is read again when it changes."""

    def __init__(self, directory: Path | None) -> None:
        self.directory = directory
        self._lists: dict[str, _Loaded] = {}  # by file name

    def _files(self) -> list[Path]:
        if self.directory is None or not self.directory.is_dir():
            return []
        return sorted(
            p for p in self.directory.glob("*") if p.suffix in (".txt", ".csv") and p.is_file()
        )

    def _refresh(self) -> dict[str, _Loaded]:
        before = self._lists
        lists: dict[str, _Loaded] = {}
        for path in self._files():
            if not _NAME.match(path.stem.lower()):
                continue
            _, known = before.get(path.name, (None, frozenset[str]()))
            try:
                stat = path.stat()
                signature = (stat.st_mtime_ns, stat.st_size)
                if before.get(path.name, (None,))[0] != signature:
                    known = frozenset(_read(path))
                lists[path.name] = (signature, known)
            except OSError:  # Windows: another program holds it. Keep what is known, try again
                lists[path.name] = (None, known)
        self._lists = lists
        return lists

    def lookup(self, found: dict[str, str]) -> list[tuple[str, str]]:
        """[(algorithm, list name)] for every one of these digests that is on a list."""
        lists = self._refresh()
        out = []
        for algorithm, value in found.items():
            names = (n for n, (_, hashes) in lists.items() if value in hashes)
            if _EICAR.get(algorithm) == value:
                out.append((algorithm, BUILTIN))
            elif (name := next(names, None)) is not None:
                out.append((algorithm, Path(name).stem.lower()))
        return out

    def status(self) -> list[ListInfo]:
        loaded = [
            ListInfo(Path(name).stem.lower(), len(hashes))
            for name, (_, hashes) in self._refresh().items()
        ]
        return [ListInfo(BUILTIN, len(_EICAR)), *loaded]


_store = HashStore(None)


def configure(directory: Path | None) -> None:
    """Point the lookup at a folder of lists (the API does this once at start-up)."""
    global _store  # noqa: PLW0603
    _store = HashStore(directory)


def current() -> HashStore:
    return _store


def hits_for_file(part: str, found: dict[str, str]) -> list[HashHit]:
    return [HashHit(part, a, source, "file") for a, source in _store.lookup(found)]


def hits_for_members(part: str, members: Iterable[str]) -> list[HashHit]:
    """SHA-256 hits for the entries of an archive (the sandbox hashes them)."""
    out: list[HashHit] = []
    for sha in members:
        out += [HashHit(part, a, s, "archive entry") for a, s in _store.lookup({"sha256": sha})]
    return out


def digests_of_file(path: Path) -> dict[str, str]:
    """SHA-256, SHA-1 and MD5 of a file on disk, read in blocks (any size)."""
    hashers = {
        "sha256": hashlib.sha256(),
        "sha1": hashlib.sha1(),  # noqa: S324  (a lookup key for lists, not security)
        "md5": hashlib.md5(),  # noqa: S324
    }
    with path.open("rb") as handle:
        while block := handle.read(1024 * 1024):
            for h in hashers.values():
                h.update(block)
    return {name: h.hexdigest() for name, h in hashers.items()}


def write_list(directory: Path, name: str, found: Iterable[str]) -> int:
    """Write `<directory>/<name>.txt` from hash-shaped words only, one per line, lowercase, no
    duplicates. Replaced atomically. Returns how many distinct hashes were written."""
    name = name.lower()
    if not _NAME.match(name):
        raise ValueError("a list name is letters, digits, dots, dashes and underscores")
    seen: dict[str, None] = {}
    for token in found:
        seen.setdefault(token)
        if len(seen) >= MAX_LINES_PER_LIST:
            break
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{name}.txt"
    temporary = target.with_suffix(".tmp")
    temporary.write_text("# hashes\n" + "\n".join(seen) + "\n", encoding="utf-8")
    temporary.replace(target)
    return len(seen)


def read_list(directory: Path, name: str) -> set[str]:
    try:
        text = (directory / f"{name.lower()}.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    return set(tokens(text))


def import_list(source: Path, name: str, directory: Path) -> int:
    """Copy the hashes out of `source` into `<directory>/<name>.txt`. Only the hashes of the listed
    files are kept, so a list with other columns or odd content cannot carry anything else in.
    ValueError: a bad list name, or no hash in the file (a list there is stays as it was)."""
    found = _read(source)
    first = next(found, None)
    if first is None:
        raise ValueError("no hashes were found in the file; nothing was changed")
    return write_list(directory, name, chain([first], found))

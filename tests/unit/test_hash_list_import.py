"""Known-bad hash lists: one match calls a file MALICIOUS on its own, so a list must take in only
the hash of the listed file, never one that whoever uploaded the sample wrote in another column."""

import hashlib
from pathlib import Path

import pytest

from core import hashlists

BAD, CLEAN = hashlists.digests(b"a bad file"), hashlists.digests(b"a clean file")


def bazaar(reporter: str = "someone", name: str = "a.exe", imphash: str = "n/a") -> str:
    """One row in the layout of MalwareBazaar's CSV export."""
    cells = [
        "2026-01-01 00:00:00", BAD["sha256"], BAD["md5"], BAD["sha1"], reporter, name, "exe",
        "application/x-dosexec", "n/a", "n/a", "n/a", imphash, "3:a:b", "T1",
    ]  # fmt: skip
    return ", ".join('"' + c.replace('"', '""') + '"' for c in cells) + "\n"


ROWS = {
    "reporter": bazaar(reporter=CLEAN["md5"]),
    "file name": bazaar(name=CLEAN["md5"] + ".exe"),
    "only a file name": bazaar(name=CLEAN["sha256"]),
    "a line break in the file name": bazaar(name="a\n" + CLEAN["sha256"]),
    "a quote in the file name": bazaar(name='a", "' + CLEAN["sha256"]),
    "imphash": bazaar(imphash=CLEAN["md5"]),
}


@pytest.mark.parametrize("name", sorted(ROWS))
def test_only_the_listed_file_becomes_known_bad(tmp_path: Path, name: str) -> None:
    source, folder = tmp_path / "recent.csv", tmp_path / "lists"
    source.write_text("# a comment\n" + ROWS[name] + bazaar(), encoding="utf-8")
    assert hashlists.import_list(source, "mb", folder) == 3
    for directory in (folder, tmp_path):  # imported, and the export put in the folder as it is
        store = hashlists.HashStore(directory)
        assert store.lookup(CLEAN) == []
        assert {a for a, _ in store.lookup(BAD)} == {"sha256", "sha1", "md5"}


SHA, MD5, OTHER = BAD["sha256"], BAD["md5"], CLEAN["sha256"]
LAYOUTS = {
    "one per line": (f"{SHA}\n{OTHER.upper()}\r\n", {SHA, OTHER}),
    "sha256sum": (f"{SHA} *{OTHER}\n", {SHA}),
    "Get-FileHash": (f"Algorithm Hash Path\nSHA256    {SHA.upper()}   C:\\x\\{OTHER}\n", {SHA}),
    "name first": (f"evil.exe,{MD5},{SHA}\n", {MD5, SHA}),
    "semicolons": (f"{SHA};{MD5};a name\n", {SHA, MD5}),
    "labelled": (f"SHA256: {SHA}\nmd5={MD5}\n", {SHA, MD5}),
    "several on a line": (f"{SHA} {OTHER}\n", {SHA, OTHER}),
    "json": (f'{{"sha256": "{SHA}",\n"md5": "{MD5}"}}\n', {SHA, MD5}),
    "wrong length": (f"{SHA}ab\n{SHA[:-1]}\n{'a' * 128}\n{MD5}\n", {MD5}),
    "cut in the middle of a line": (f"{MD5}\n{SHA[:50]}", {MD5}),
}


@pytest.mark.parametrize("name", sorted(LAYOUTS))
@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_common_layouts_and_encodings_are_read(tmp_path: Path, name: str, encoding: str) -> None:
    text, expected = LAYOUTS[name]
    source = tmp_path / "in.txt"
    source.write_bytes(text.encode(encoding))
    assert hashlists.import_list(source, "x", tmp_path / "lists") == len(expected)
    assert hashlists.read_list(tmp_path / "lists", "x") == expected


def test_a_file_without_hashes_does_not_replace_a_list(tmp_path: Path) -> None:
    hashlists.write_list(tmp_path / "lists", "mine", [SHA])
    source = tmp_path / "page.html"
    source.write_text("<html>please sign in</html>", encoding="utf-8")
    with pytest.raises(ValueError, match="no hashes"):
        hashlists.import_list(source, "mine", tmp_path / "lists")
    assert hashlists.read_list(tmp_path / "lists", "mine") == {SHA}


def test_an_empty_file_is_never_known_bad(tmp_path: Path) -> None:
    (tmp_path / "l.txt").write_text("\n".join([*hashlists.digests(b"").values(), SHA]) + "\n")
    store = hashlists.HashStore(tmp_path)
    assert store.lookup(hashlists.digests(b"")) == []
    assert store.lookup({"sha256": SHA}) == [("sha256", "l")]


def test_a_list_that_cannot_be_read_for_a_moment_is_read_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows refuses to open a file that an antivirus or a download holds."""
    (tmp_path / "a.txt").write_text(MD5 + "\n")
    (tmp_path / "b.txt").write_text(SHA + "\n")
    real, locked = Path.open, True

    def opening(self: Path, *args: object, **kw: object) -> object:
        if locked and self.name == "b.txt":
            raise PermissionError("in use")
        return real(self, *args, **kw)  # type: ignore[call-overload]

    monkeypatch.setattr(Path, "open", opening)
    store = hashlists.HashStore(tmp_path)
    assert store.lookup({"sha256": SHA}) == []
    assert store.lookup({"md5": MD5}) == [("md5", "a")]
    locked = False
    assert store.lookup({"sha256": SHA}) == [("sha256", "b")]
    locked = True  # held again while it is being updated: what was known stays known
    (tmp_path / "b.txt").touch()
    with real(tmp_path / "b.txt", "a") as handle:
        handle.write(OTHER + "\n")
    assert store.lookup({"sha256": SHA}) == [("sha256", "b")]
    locked = False
    assert store.lookup({"sha256": OTHER}) == [("sha256", "b")]


def test_a_list_that_disappears_during_the_look_up_does_not_stop_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "a.txt").write_text(MD5 + "\n")
    store = hashlists.HashStore(tmp_path)
    monkeypatch.setattr(store, "_files", lambda: [tmp_path / "a.txt", tmp_path / "gone.txt"])
    assert store.lookup({"md5": MD5}) == [("md5", "a")]
    assert hashlib.md5(b"a bad file").hexdigest() == MD5  # noqa: S324

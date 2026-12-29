"""A malware upload chooses its own file name and tags. A hash written there must not end up on the
known-bad list, where one match alone calls a file MALICIOUS."""

import asyncio
from pathlib import Path

import httpx

from core import hashlists
from core.intel import hashfeed
from core.intel.http import make_client

SHA256, MD5, SHA1 = "a1" * 32, "b2" * 16, "c3" * 20  # the uploaded sample
VICTIM, VICTIM_MD5 = "d4" * 32, "e5" * 16  # harmless files someone wants called malware
HEADER = (
    '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name",'
    '"file_type_guess","signature","imphash"\r\n'
)


def row(name: str, imphash: str = "n/a") -> str:
    cells = ["2026-12-01 10:00:00", SHA256, MD5, SHA1, "someone", name, "exe", "n/a", imphash]
    return ", ".join('"' + c.replace('"', '""') + '"' for c in cells) + "\r\n"


def sync(tmp_path: Path, text: str) -> tuple[str, set[str]]:
    client = make_client(httpx.MockTransport(lambda _: httpx.Response(200, text=text)))
    status, _, _ = asyncio.run(hashfeed.sync(tmp_path, client, "key", force=True))
    return status, set(hashlists.read_list(tmp_path, hashfeed.NAME))


def test_a_hash_in_a_file_name_or_a_later_column_is_not_a_known_bad_file(tmp_path: Path) -> None:
    names = [
        VICTIM, f"{VICTIM}.exe", f'x","{VICTIM}', f"line\n{VICTIM}", f'line\n"{VICTIM}", "x',
        f"{VICTIM} {VICTIM_MD5}",
    ]  # fmt: skip
    status, kept = sync(tmp_path, HEADER + "".join(row(n, VICTIM_MD5) for n in names))
    assert status == "updated" and kept == {SHA256, MD5, SHA1}


def test_the_layouts_seen_so_far_still_work(tmp_path: Path) -> None:
    text = f'{SHA256.upper()}\n"2026-12-01","{MD5}","{SHA1}","name"\n{VICTIM}\n'
    assert sync(tmp_path, text) == ("updated", {SHA256, MD5, SHA1, VICTIM})


def test_a_page_that_only_mentions_a_hash_is_not_a_list(tmp_path: Path) -> None:
    status, kept = sync(tmp_path, f"<html>error {SHA256} for request</html>")
    assert (status, kept) == ("error", set())

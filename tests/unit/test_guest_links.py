"""Links the sandbox must see in plain text, whatever stands directly in front of them."""

import pytest
import textscan


@pytest.mark.parametrize(
    "before",
    ["点击", "ссылка", "リンク", "اضغط", "é", "_", "(", ":", "\u200b", ""],
)
@pytest.mark.parametrize("url", ["https://evil-site.test/x", "www.evil-site.test/x"])
def test_a_link_is_found_directly_after_any_script(before: str, url: str) -> None:
    assert textscan.find_urls(f"{before}{url} end") == ((url,), False)


def test_a_word_that_only_ends_like_a_scheme_is_still_not_a_link() -> None:
    assert textscan.find_urls("seewww.example.test and 2www.example.test")[0] == ()

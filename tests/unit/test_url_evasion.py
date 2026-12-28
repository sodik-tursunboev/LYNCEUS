"""Cheap ways of writing a phishing address that made one rule stay silent (deep review).

Each case is the address the rule was written for, spelled so that a browser still opens the same
page and the rule no longer saw it. Reserved hosts only; nothing is fetched."""

import pytest

from core.detection.engine import analyze_url


def rules(url: str) -> set[str]:
    return {s.rule_id for s in analyze_url(url).verdict.signals}


# ---- the decoy in front of the @ -----------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://https:%2F%2Fpaypal.com%2Flogin@evil.test/",  # the user name is only "https"
        "https://https:%2F%2Fbank.example@evil.test/",
        "https://x:www.ing.pl@evil.test/",
        "https://:www.bank.example@evil.test/",
        "https://ing%2Epl@evil.test/",  # browsers keep the %2E as it was written
        "https://%70aypal@evil.test/",
        "https://bank%2Eexample@evil.test/",
    ],
)
def test_the_whole_text_before_the_at_is_read(url: str) -> None:
    signals = {s.rule_id: s.description for s in analyze_url(url).verdict.signals}
    text = signals["url.userinfo_deception"]
    assert text.endswith("the real host is evil.test")


@pytest.mark.parametrize(
    "url",
    [
        "https://alice@example.test/",
        "https://alice:" + "s3cr.et@example.test/",  # a dot in a password is not a site
        "https://example.test/www.paypal.com@x",  # an @ in the path
        "https://example.test/?u=paypal.com@x",
    ],
)
def test_ordinary_credentials_and_a_later_at_are_not_a_decoy(url: str) -> None:
    assert "url.userinfo_deception" not in rules(url)


def test_the_password_part_never_reaches_the_evidence() -> None:
    a = analyze_url("https://paypal.com:SECRETMARK@evil.test/")
    assert "url.userinfo_deception" in {s.rule_id for s in a.verdict.signals}
    assert "secretmark" not in str(a.verdict.model_dump()).lower()
    assert all("secretmark" not in e.summary.lower() for e in a.evidence)


# ---- a login page whose name is percent-encoded --------------------------------------------------


@pytest.mark.parametrize(
    "path", ["l%6Fgin", "%6cogin.php", "wp-content/sec%75re.html", "x%2Flogin"]
)
def test_a_login_path_is_read_decoded(path: str) -> None:
    assert "url.login_path" in rules(f"https://evil.test/{path}")

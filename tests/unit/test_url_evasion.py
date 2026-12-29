"""Cheap ways of writing a phishing address that made one rule stay silent (deep review).

Each case is the address the rule was written for, spelled so that a browser still opens the same
page and the rule no longer saw it. Reserved hosts only; nothing is fetched."""

import pytest

from core.detection.engine import analyze_url
from core.urls.parse import UrlFlag


def rules(url: str) -> set[str]:
    return {s.rule_id for s in analyze_url(url).verdict.signals}


# ---- the decoy in front of the @ -----------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        # in this one the user name is only "https"
        "https://https:%2F%2Fpaypal.com%2Flogin@evil.test/",  # pragma: allowlist secret
        "https://https:%2F%2Fbank.example@evil.test/",  # pragma: allowlist secret
        "https://x:www.ing.pl@evil.test/",  # pragma: allowlist secret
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


# ---- a brand written with lookalike letters ------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "p\u1ea1ypal.test",  # one accent: the letters are all Latin, so no alphabet is mixed
        "\u0105llegro.test",
        "mb\u00e0nk.test",
        "faceb\u00f6\u00f6k.test",
        "goog\u0142e.test",  # a stroke, not an accent that splits off
        "p\u1ea1ypal-login.test",  # the brand is one word of the label
        "konto-\u0430llegro.test",  # Cyrillic a
        "p\u1ea1ypal.login.test",
    ],
)
def test_a_brand_with_lookalike_letters_is_seen(host: str) -> None:
    assert "url.homograph_brand" in rules(f"https://{host}/")


@pytest.mark.parametrize(
    "host",
    [
        "\u00e4pple.test",  # Swedish for apple
        "all\u00e9gro.test",
        "\u00fcber.test",  # a dictionary word: only an exact lookalike counts
        "\u00fcber-uns.test",
        "m\u00fcnchen-info.test",
        "paypal-opini\u0119.test",  # the accent is in the other word; brand rules see this one
        "gda\u0144sk.test",
        "\u017c\u00f3\u0142w.test",
    ],
)
def test_ordinary_accented_names_are_not(host: str) -> None:
    assert "url.homograph_brand" not in rules(f"https://{host}/")


# ---- an address without a scheme, and one pasted with an invisible character ---------------------


@pytest.mark.parametrize("raw", ["www.paypal.com:x@evil.test/login", "paypal.com:443@evil.test"])
def test_a_password_after_a_name_with_dots_is_not_a_scheme(raw: str) -> None:
    a = analyze_url(raw)
    assert a.url is not None and a.url.host == "evil.test" and a.url.scheme == "https"
    assert "url.userinfo_deception" in {s.rule_id for s in a.verdict.signals}


@pytest.mark.parametrize(
    ("raw", "scheme"),
    [
        ("com.example.app:/oauth?code=a@b", "com.example.app"),  # a phone app's own scheme
        ("mailto:a@example.test", "mailto"),
        ("sip:a@example.test", "sip"),
        ("http.://com/x@y", "http."),
    ],
)
def test_real_schemes_are_still_schemes(raw: str, scheme: str) -> None:
    a = analyze_url(raw)
    assert a.url is not None and a.url.scheme == scheme


@pytest.mark.parametrize("before", ["\u200b", "\ufeff", "\u202a\u200b", " \u200b"])
def test_an_invisible_character_in_front_does_not_change_the_host(before: str) -> None:
    a = analyze_url(before + "https://paypal-login.test/x")
    assert a.url is not None and a.url.normalized == "https://paypal-login.test/x"
    assert a.url.has(UrlFlag.INVISIBLE_CHARS) and not a.url.has(UrlFlag.SCHEME_ASSUMED)
    assert {"url.combosquat", "url.parser_tricks"} <= {s.rule_id for s in a.verdict.signals}


def test_only_invisible_characters_are_not_a_url() -> None:
    assert analyze_url("\u200b\u200b").url is None

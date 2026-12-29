"""What a person reads in a sender's name, against what the rules read: the same name must give the
same answer in every process, and lookalike letters, a malformed address or a harmless first entry
must not take the brand out of sight."""

import os
import subprocess
import sys
from collections.abc import Sequence
from email.header import Header
from pathlib import Path

import pytest
from mailhelp import analyze, eml, fired

ROOT = Path(__file__).resolve().parents[2]
BRAND = "email.display_name_brand"


def rules_for(sender: str, extra_headers: Sequence[tuple[str, str]] = ()) -> set[str]:
    name, _, address = sender.rpartition(" <")
    if not name.isascii():
        sender = f"{Header(name, 'utf-8').encode()} <{address}"
    msg = eml(sender="PLACE@HOLDER.test", extra_headers=extra_headers)
    return fired(msg.replace(b"PLACE@HOLDER.test", sender.encode()))


@pytest.mark.parametrize("name", ["Credit Agricole", "Bank of America", "Pay Pal", "Wells Fargo"])
def test_a_name_in_several_words_gives_the_same_answer_in_every_process(name: str) -> None:
    code = (
        "import sys; sys.path[:0] = ['tests', 'core/sandbox/guest']\n"
        "from mailhelp import eml, fired\n"
        f"print({BRAND!r} in fired(eml(sender='{name} <x@evil-site.test>')))"
    )
    for seed in range(6):
        out = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code],
            cwd=ROOT, env={**os.environ, "PYTHONHASHSEED": str(seed), "PYTHONPATH": str(ROOT)},
            capture_output=True, text=True, timeout=60, check=True,
        )  # fmt: skip
        assert out.stdout.strip() == "True", f"seed {seed}"


@pytest.mark.parametrize(
    "name",
    [
        "\u0420ay\u0420al Support",  # Cyrillic Er for P
        "\uff30\uff41\uff59\uff30\uff41\uff4c",  # fullwidth
        "\U0001d40f\U0001d41a\U0001d432\U0001d40f\U0001d41a\U0001d425",  # mathematical bold
        "P\u00e1yPal",  # an accent
        "Pay\u200bPal",  # a zero-width space
        "Pay\u00adPal",  # a soft hyphen
        "PayPaI",  # a capital I for the l
        "PayPa\u0406",  # the same in Cyrillic
        "\u041c\u0406\u0421ROSOFT",  # M, I and S
        "\u0406NG Bank",  # a short name with one foreign letter
        "\u0391mazon",  # Greek Alpha
    ],
)
def test_letters_that_look_like_the_brand_are_the_brand(name: str) -> None:
    assert BRAND in rules_for(f"{name} <help@evil-site.test>")


@pytest.mark.parametrize(
    "name",
    [
        "Terminal LNG \u015awinouj\u015bcie",  # not ING
        "Western Bank",  # rn is not m
        "Kiarna Smith",
        "Zo\u00eb Ba\u0142tycka",
        "\u041e\u043b\u044c\u0433\u0430 \u041f\u0435\u0442\u0440\u043e\u0432\u0430",
        "\u5f20\u4f1f",
        "Fiona McIntosh",
    ],
)
def test_ordinary_names_are_not_brands(name: str) -> None:
    assert BRAND not in rules_for(f"{name} <someone@sender.test>")


@pytest.mark.parametrize(
    "domain",
    [
        "paypal.com#.evil-site.test",
        "paypal.com?.evil-site.test",
        "paypal.com\\.evil-site.test",
        "paypal.com/.evil-site.test",
        "paypal%2ecom",
        "a" + ".x" * 130 + ".evil-site.test",  # over the length of a domain
    ],
)
def test_an_address_that_only_a_url_parser_reads_as_the_brand_does_not_vouch(domain: str) -> None:
    raw = eml(sender="x@y.test").replace(b"x@y.test", f"PayPal <s@{domain}>".encode())
    assert BRAND in fired(raw)
    evidence = analyze(raw).report.evidence
    said = next(e.summary for e in evidence if "display name" in e.summary)
    assert "paypal.com" not in said and len(said) < 120


@pytest.mark.parametrize(
    "name",
    [
        "Klaus Heinz",  # klau-SHEIN-z
        "Ing. Jan Nov\u00e1k",  # an engineer's title, in several countries
        "Dr. Ing. Hans Meier",
        "Chase Miller",
        "Purchase Department",
        "Pineapple Studio",
        "General Ledger",
        "Luis Santander",
        "Hotel Booking Office Krakow",
        "uncle_slacky",
        "Paying Team",
    ],
)
@pytest.mark.parametrize("domain", ["sender.test", "gmail.com"])
def test_people_and_offices_whose_name_holds_a_brand_are_left_alone(name: str, domain: str) -> None:
    assert BRAND not in rules_for(f"{name} <someone@{domain}>")


@pytest.mark.parametrize(
    "name",
    ["PayPal Support", "PayPalSupport", "Pay Pal", "ING", "ING Bank \u015al\u0105ski",
     "Chase Fraud Alert", "ChaseSupport", "Apple ID", "Santander Bank", "Booking.com", "Visa 4421",
     "InPost Paczkomat 12"],
)  # fmt: skip
@pytest.mark.parametrize("domain", ["evil-site.test", "gmail.com", "outlook.com", "proton.me"])
def test_a_brand_is_named_from_any_address_that_anyone_can_have(name: str, domain: str) -> None:
    assert BRAND in rules_for(f"{name} <help.desk7@{domain}>")


@pytest.mark.parametrize(
    ("sender", "flagged"),
    [
        ("Google Security <x9@gmail.com>", True),  # Google itself writes from google.com
        ("Gmail Team <x9@googlemail.com>", True),
        ("Microsoft account team <x9@outlook.com>", True),
        ("Jan Gmail <jan@gmail.com>", False),  # how people name a second mailbox
        ("Microsoft Outlook <jan@outlook.com>", False),
        ("iCloud <jan@icloud.com>", False),
        ("Microsoft Outlook Support <postmaster@outlook.com>", False),  # not one anyone can have
        ("PayPal <service@mail.google.com>", False),  # a company's own domain still vouches
    ],
)
def test_the_providers_name_on_its_own_mailboxes(sender: str, flagged: bool) -> None:
    assert (BRAND in rules_for(sender)) is flagged


def test_the_brand_itself_still_passes() -> None:
    assert BRAND not in rules_for("PayPal <service@mail.paypal.com>")
    assert BRAND not in rules_for("P\u00e1yPal <service@PayPal.com.>")


def test_a_brand_behind_a_harmless_first_address_is_seen() -> None:
    assert BRAND in rules_for("Alice <alice@sender.test>, PayPal <x@evil-site.test>")
    twice = [("From", "PayPal <x@evil-site.test>")]
    assert BRAND in rules_for("Alice <alice@sender.test>", extra_headers=twice)


def test_a_second_reply_address_elsewhere_is_seen() -> None:
    def replies(value: str) -> bool:
        headers = [("Reply-To", value)]
        return "email.reply_to_mismatch" in rules_for("a@sender.test", extra_headers=headers)

    assert replies("a@sender.test, crook@evil-site.test")
    assert not replies("a@sender.test, b@mail.sender.test")


def test_invisible_and_foreign_letters_do_not_hide_urgent_wording() -> None:
    plain = "Urgent! Your account will be suspended. Verify your account and confirm your password."
    assert "email.social_engineering" in fired(eml(text=plain))
    for trick in (
        plain.replace("e", "\u0435"),  # Cyrillic
        plain.replace("ss", "s\u200bs").replace("cc", "c\u00adc").replace("rg", "r\u200bg"),
    ):
        assert "email.social_engineering" in fired(eml(text=trick))

"""A brand's name written so that a person reads it and a program does not (deep review of
rules/page)."""

import pytest

from core.detonate.models import PageReport
from rules.page import evaluate


def fired(title: str = "", heading: str = "", password: bool = True) -> set[str]:
    fields = [{"type": "email", "hint": "email"}]
    if password:
        fields.append({"type": "password", "hint": "pw"})
    url = "https://secure-check.example/"
    return {
        rule.id
        for rule, _ in evaluate(
            PageReport.model_validate({
                "status": "ok", "final_url": url, "http_status": 200, "title": title,
                "headings": [heading] if heading else [],
                "forms": [{"action": url, "method": "post", "fields": fields}],
            })
        )
    }  # fmt: skip


@pytest.mark.parametrize(
    "name",
    [
        "Micro\u00adsoft", "Mi\u200bcro\u2060soft", "Micro\ufe0fsoft", "\u202aMicrosoft\u202c",
        "\uff2d\uff49\uff43\uff52\uff4f\uff53\uff4f\uff46\uff54",  # full width
        "\U0001d40cicrosoft",  # a mathematical bold M
        "Microsoft", "Microsoft\u2122", "Microsoft\u00ae",
    ],
)  # fmt: skip
def test_a_brand_a_person_reads_is_a_brand(name: str) -> None:
    assert "page.brand_credential" in fired(title=f"{name} account")
    assert "page.brand_credential" in fired(heading=f"Welcome to {name}")


def test_sign_in_words_are_read_the_same_way() -> None:
    title = "Microsoft: Sign\u00a0in\u200b to your acc\u00adount"
    assert "page.brand_credential" in fired(title=title, password=False)


@pytest.mark.parametrize("title", ["Micro soft drinks", "Our garden club", "Con\u00adtinue"])
def test_an_ordinary_title_names_no_brand(title: str) -> None:
    assert "page.brand_credential" not in fired(title=title)

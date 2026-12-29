"""A page cannot choose what the detonator reads of it (the real container; skipped without Docker
and the image). Both pages are the same sign-in kit: one names its fields and images after the
properties the reader uses, the other replaces the browser's own functions."""

import pytest

from rules.page import evaluate
from tests.detonator.helpers import needs_docker, offline

pytestmark = needs_docker


@pytest.mark.parametrize("name", ["clobbered.html", "tampered.html"])
def test_a_page_that_tampers_with_the_reader_is_still_read(name: str) -> None:
    r, err = offline(name)
    assert (r.status, r.error) == ("ok", None), err[-800:]
    assert r.title == "Sign in to your Microsoft account" and r.headings == ["Microsoft"]
    assert [f.type for f in r.forms[0].fields][-2:] == ["email", "password"]
    public = r.model_copy(update={"final_url": "https://secure-check.example/"})
    assert {"page.brand_credential", "page.form_offsite"} <= {x.id for x, _ in evaluate(public)}

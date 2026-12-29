"""Rules about who the message claims to be from."""

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from itertools import accumulate

from core.urls.parse import ParsedUrl, parse_url
from rules.email import Ctx, rule
from rules.email.data import latin, lists
from rules.url.data import Brand, brands, official_domains, without_accidents

_SPLIT = re.compile(r"[^a-z0-9]+")
_URL_SYNTAX = re.compile(r"[\x00-\x20/\\?#@:%]")
_SERVER = re.compile(r"([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10})(?=[\s(]|$)")
_CAPITAL_I = re.compile(r"(?<=[a-z])I")  # "PayPaI"


def is_domain(domain: str) -> bool:
    """False for what a URL parser would cut short: `paypal.com#.evil.example` is not paypal.com."""
    return 0 < len(domain) <= 253 and not _URL_SYNTAX.search(domain)


def registered(domain: str) -> str | None:
    """The registered domain of a sender address' domain, as a browser would read it."""
    if not is_domain(domain):
        return None
    parsed = parse_url("https://" + domain + "/")
    return parsed.registered_domain if isinstance(parsed, ParsedUrl) else None


@rule("email.multiple_from", "sender")
def multiple_from(ctx: Ctx) -> str | None:
    n = ctx.scan.headers.from_count
    return f"message has {n} From headers; mail clients show only one" if n > 1 else None


def _matches(brand: Brand, words: list[str]) -> Iterator[tuple[str, list[str]]]:
    """Where a sender's name names this brand: the term, and what else the name says. As a word, as
    words that make it up ("Pay Pal"), or as part of a longer word ("PayPalSupport"). Never across
    two words that only happen to spell it: "Klaus Heinz" is not Shein."""
    joined = "".join(words)
    bounds = list(accumulate(map(len, words), initial=0))  # where each word starts, then the end
    for term in (t.replace("-", "") for t in brand.terms):
        at = joined.find(term)
        while at >= 0:
            end = at + len(term)
            i, j = bisect_right(bounds, at) - 1, bisect_left(bounds, end)  # it is in words[i:j]
            before, after = joined[bounds[i] : at], joined[end : bounds[j]]
            whole = j - i == 1 and not before and not after
            if whole or (len(term) >= 5 and (j - i == 1 or not before)):
                beside = [*words[:i], before, after, *words[j:]]
                yield term, [w for w in beside if w.isalpha()]
            at = joined.find(term, at + 1)


@rule("email.display_name_brand", "sender")
def display_name_brand(ctx: Ctx) -> str | None:
    """`"PayPal Support" <help@evil.example>`: the name a person reads, not the address.

    Two cases need nothing but sender words ("support", "bank") beside the brand: a brand that is
    also a name or an ordinary word ("Ing. Jan Novak"), and someone whose mailbox is the brand's
    ("Jan Gmail"); the second also needs at least one ("Google Security" at gmail.com)."""
    data = lists()
    said = set(data["sender_words"])
    for sender in ctx.scan.headers.from_:  # each of them: a client may show any
        name = without_accidents(_CAPITAL_I.sub("l", latin(sender.name)).lower())
        words = [w for w in _SPLIT.split(name) if w]
        mine = registered(sender.domain) or sender.domain
        anyone = mine in data["open_mailboxes"]
        reserved = sender.addr.rpartition("@")[0].lower() in data["mailbox_own_senders"]
        if (mine in official_domains() and not anyone) or (anyone and reserved):
            continue
        for b in brands():
            known = said | {t.replace("-", "") for t in b.terms}
            for term, beside in _matches(b, words):
                ordinary = not b.fuzzy or term in data["brand_words"]
                if (ordinary or mine in b.domains) and not known.issuperset(beside):
                    continue
                if mine in b.domains and said.isdisjoint(beside):
                    continue
                where = mine if is_domain(mine) else "a malformed domain"
                kind = "a mailbox anyone can open, at " if anyone else ""
                return f"display name names {b.name} but the address is on {kind}{where}"
    return None


@rule("email.reply_to_mismatch", "sender")
def reply_to_mismatch(ctx: Ctx) -> str | None:
    headers = ctx.scan.headers
    if not headers.from_ or not headers.reply_to:
        return None
    sender = registered(headers.from_[0].domain)
    for address in headers.reply_to:  # a reply goes to all of them
        reply = registered(address.domain)
        if sender and reply and sender != reply:
            return f"replies go to {reply}, not to the sender's domain {sender}"
    return None


@rule("email.auth_failure", "authentication")
def auth_failure(ctx: Ctx) -> str | None:
    """Only as trustworthy as whoever added the header; absent or `none` results prove nothing."""
    auth = ctx.scan.headers.auth
    failed = [
        f"{name}={value}"
        for name, value in (("dmarc", auth.dmarc), ("spf", auth.spf), ("dkim", auth.dkim))
        if value in ("fail", "softfail")
    ]
    # its name only: receivers may leave it out, and then this is the sender's own text
    named = _SERVER.match(auth.authserv or "")
    where = named.group(1) if named else "an unnamed server"
    return f"{', '.join(failed)} according to {where}" if failed else None


def _sender_rule(url_rule_id: str) -> None:
    name = url_rule_id.removeprefix("url.")

    def check(ctx: Ctx) -> str | None:
        if ctx.sender is None:
            return None
        for signal in ctx.sender.verdict.signals:
            if signal.rule_id == url_rule_id:
                return f"sender domain: {signal.description}"
        return None

    rule(f"email.sender.{name}", "sender")(check)


for _id in (
    "url.homograph_brand", "url.mixed_script", "url.typosquat", "url.combosquat",
    "url.brand_in_subdomain", "url.brand_in_domain",
):  # fmt: skip
    _sender_rule(_id)

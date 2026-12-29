"""Rules about who the message claims to be from."""

import re

from core.urls.parse import ParsedUrl, parse_url
from rules.email import Ctx, rule
from rules.email.data import latin
from rules.url.data import brands, official_domains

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


@rule("email.display_name_brand", "sender")
def display_name_brand(ctx: Ctx) -> str | None:
    """`"PayPal Support" <help@evil.example>`: the name a person reads, not the address."""
    for sender in ctx.scan.headers.from_:  # each of them: a client may show any
        words = _SPLIT.split(_CAPITAL_I.sub("l", latin(sender.name)).lower())
        joined = "".join(words)
        mine = registered(sender.domain) or sender.domain
        for b in brands():
            named = any(t in words or (len(t) >= 5 and t in joined) for t in b.terms)
            if named and mine not in official_domains() and mine not in b.domains:
                where = mine if is_domain(mine) else "a malformed domain"
                return f"display name names {b.name} but the address is on {where}"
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

"""Rules about where the URL really points: IP-literal hosts and the userinfo trick."""

import re
from urllib.parse import unquote

from core.urls.parse import HostKind, ParsedUrl, UrlFlag
from rules.url import rule
from rules.url.data import brands, official_domains


@rule("url.ip_literal", "host")
def ip_literal(u: ParsedUrl) -> str | None:
    if u.host_kind in (HostKind.IPV4, HostKind.IPV6):
        return f"host is an IP address ({u.ip_address})"
    return None


@rule("url.ip_obfuscated", "host")
def ip_obfuscated(u: ParsedUrl) -> str | None:
    if u.has(UrlFlag.IP_OBFUSCATED):
        return f"IP address written in an obfuscated form; it means {u.ip_address}"
    if u.has(UrlFlag.IPV4_MAPPED):
        return f"IPv4 address wrapped in IPv6; it means {u.mapped_ipv4}"
    return None


def _before_the_at(u: ParsedUrl) -> str:
    """All of it, decoded, as a reader sees it: in `https://https:%2F%2Fpaypal.com@evil.example/`
    the user name is only `https` and the password part holds the decoy. Never put in evidence."""
    authority = re.split(r"[/?#]", u.normalized.partition("//")[2], maxsplit=1)[0]
    return unquote(authority.rpartition("@")[0]).lower()


@rule("url.userinfo_deception", "deception")
def userinfo_deception(u: ParsedUrl) -> str | None:
    """`https://paypal.com@evil.example/`: the text before @ is decoration, the host is after it."""
    if not u.has(UrlFlag.USERINFO) or u.host_kind is HostKind.NONE:
        return None
    name = _before_the_at(u)
    words = "." + " .".join(re.split(r"[^a-z0-9.-]+", name)) + " "  # `.paypal.com .login `
    if any(f".{d} " in words for d in official_domains()):
        return f"a known brand's domain sits before the @; the real host is {u.host}"
    if any(t in name for b in brands() for t in b.terms if len(t) >= 5):
        return f"a known brand's name sits before the @; the real host is {u.host}"
    if "." in unquote(u.username or "") or "//" in name or ".www." in words:
        return f"a domain-like name sits before the @; the real host is {u.host}"
    return None

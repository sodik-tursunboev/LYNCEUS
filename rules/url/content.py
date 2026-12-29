"""Rules about what the URL carries: shorteners, redirects, credential bait, odd structure."""

import base64
import binascii
import re
from collections.abc import Iterator
from urllib.parse import parse_qsl, unquote

from core.urls.parse import HostKind, ParsedUrl, UrlFlag, parse_url
from rules.url import rule
from rules.url.data import brands, lists, official_domains, scoring, without_accidents

CREDENTIAL_PHISH = "T1598.003"  # ATT&CK v20: Phishing for Information: Spearphishing Link
MALICIOUS_LINK = "T1204.001"  # ATT&CK v20: User Execution: Malicious Link

_MAX_LAYERS = 4  # encodings peeled off one value, and redirects followed inside a redirect
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_BASE64_HTTP = "aHR0c"  # how "http:" and "https:" start in base64
_ABSOLUTE = re.compile(r"(https?):([/\\]*)|[/\\]{2}", re.I)
_AMP = re.compile(r"/+amp/+(?:s/+)?[^/]+\.[^/]+", re.I)
_WEB_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]{0,15}:[/\\]", re.I)  # bounded: it is searched for
_EDGES = "".join(map(chr, range(0x21)))  # what a browser trims from both ends of a URL
_VANISHES = dict.fromkeys(map(ord, "\t\n\r"))  # and what it drops inside one
_DOUBLE_ENCODED = re.compile(r"%25[0-9A-Fa-f]{2}")
_WORD = re.compile(r"[^a-z0-9]+")
_TRICKS = {
    UrlFlag.BACKSLASH: "backslash in the URL",
    UrlFlag.CONTROL_CHARS: "control characters",
    UrlFlag.INVISIBLE_CHARS: "invisible characters",
    UrlFlag.INTERIOR_WHITESPACE_REMOVED: "tab or newline inside the URL",
    UrlFlag.HOST_PERCENT_ENCODED: "percent-encoded host",
    UrlFlag.DOUBLE_ENCODED: "double percent-encoding",
}


def _official(u: ParsedUrl) -> bool:
    return u.registered_domain in official_domains()


def _params(u: ParsedUrl) -> list[tuple[str, str]]:
    """Every parameter: the parser's 8192-character cap is the bound. Reading only the first ones
    would let `a&a&a&...` in front of the real one hide it."""
    return parse_qsl(u.query, keep_blank_values=True)


def _base64_text(value: str) -> str | None:
    if not _BASE64.fullmatch(value):
        return None
    raw = value.replace("-", "+").replace("_", "/").rstrip("=")
    try:
        return base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
    except binascii.Error:
        return None


def _base64_url(value: str) -> str | None:
    text = _base64_text(value.replace(" ", "+"))  # the query parser read a raw "+" as a space
    return text if text and text.lower().startswith(("http://", "https://", "//")) else None


def _absolute(u: ParsedUrl, value: str) -> str | None:
    """`value` as the absolute URL a browser would make of it when `u`'s site redirects there, or
    None when it stays on the site. Spaces around it and tabs and newlines inside it vanish, a
    backslash is a slash (`/\\evil.example`), and `http:x` is absolute seen from an https page while
    `https:x` is only a path there."""
    text = value.strip(_EDGES).translate(_VANISHES)
    m = _ABSOLUTE.match(text)
    if m is None or (m[1] and len(m[2]) < 2 and m[1].lower() == u.scheme):
        return None
    return text


def _same_site(u: ParsedUrl, t: ParsedUrl) -> bool:
    if t.host == u.host:  # also when neither has a registered domain: a router at 192.168.1.1
        return True
    if t.registered_domain is not None and t.registered_domain == u.registered_domain:
        return True
    known = official_domains()
    brand = known.get(u.registered_domain or "")
    return brand is not None and brand == known.get(t.registered_domain or "")  # google -> gmail


def _elsewhere(u: ParsedUrl, candidate: str) -> ParsedUrl | None:
    """The parsed target, if it is an absolute URL on a different site from `u`."""
    text = _absolute(u, candidate)
    t = parse_url(text) if text is not None else None
    if not isinstance(t, ParsedUrl) or t.host is None or _same_site(u, t):
        return None
    return t


def _targets(u: ParsedUrl) -> Iterator[tuple[str, str, ParsedUrl]]:
    """(parameter, how it was hidden, target) for every off-site URL in the query."""
    for name, value in _params(u):
        hidden = ""
        candidate = value
        if "%" in value:
            candidate, hidden = unquote(value), "double-encoded"
        decoded = _base64_url(candidate)
        if decoded:
            candidate, hidden = decoded, "base64-encoded"
        target = _elsewhere(u, candidate)
        if target:
            yield name.lower(), hidden, target


def shared_host(host: str) -> bool:
    """An official host where anyone can publish content (`shared_hosts`)."""
    return any(host == h or host.endswith("." + h) for h in lists()["shared_hosts"])


def _leaves(u: ParsedUrl, value: str, depth: int) -> bool:
    """Does this piece of the query lead off the official site, however it is wrapped? What cannot
    be read to the end counts as leaving."""
    text = value
    for _ in range(_MAX_LAYERS):
        address = _absolute(u, text)
        inside = _WEB_ADDRESS.search(
            text
        )  # `a=1;q=https://...`, JSON, an invisible first character
        if address is None and inside:
            address = text[inside.start() :]
        if address is not None:
            t = parse_url(address)
            return (
                not isinstance(t, ParsedUrl)
                or t.host is None
                or not _same_site(u, t)
                or shared_host(t.host)
                or hands_over_control(t, depth - 1)
            )
        inner = unquote(text)
        if inner == text:  # not percent-encoded: base64, perhaps behind a prefix (Bing's `u=a1...`)
            start = text.find(_BASE64_HTTP)
            run = _BASE64.match(text, start) if start >= 0 else None
            inner = (_base64_text(run[0]) if run else None) or text
        if inner == text:
            return False
        text = inner
    return True


def hands_over_control(u: ParsedUrl, depth: int = _MAX_LAYERS) -> bool:
    """True when the URL passes the visitor on to another site: an off-site URL in ANY query
    parameter or in its name (not only the well-known redirect names), a redirect inside a
    redirect, an address in the path (AMP viewers), or an endpoint known to redirect to an address
    it does not show. Such a link on an official domain is not "the official site", so the allowlist
    must not vouch for it (independent review R1). It decides only that: it adds no score."""
    if depth <= 0:
        return True
    path = unquote(u.path)
    if _AMP.match(path) or _WEB_ADDRESS.search(path):
        return True
    if f"{u.registered_domain}{path.lower().rstrip('/')}" in lists()["opaque_redirects"]:
        return True
    return any(_leaves(u, text, depth) for pair in _params(u) for text in pair if text)


@rule("url.shortener", "obfuscation")
def shortener(u: ParsedUrl) -> str | None:
    """Destination unknown, and that is all it means: too weak to flag anything alone."""
    if u.registered_domain in lists()["shorteners"]:
        return f"URL shortener ({u.registered_domain}): the destination is unknown"
    return None


def _share_dialog(u: ParsedUrl) -> bool:
    """An official site's share dialog: its url parameter is the page being shared, shown to the
    visitor in a dialog; nobody is sent there. Only on official domains, whose endpoints are known,
    and only for the listed paths, so a real redirector (google.com/url, linkedin.com/redir/...) is
    unaffected. Found on real browsing in E1 (four LinkedIn share links flagged)."""
    if not _official(u):
        return False
    path = u.path.lower().rstrip("/") or "/"
    names = {name.lower() for name, _ in _params(u)}
    for entry in lists()["share_paths"]:
        share_path, _, needs = entry.lower().partition("?")
        if path == share_path and (not needs or needs in names):
            return True
    return False


def _idp_host(host: str | None) -> bool:
    """DA5: a sign-in service's own host. Its `redirect_uri` names the app that asked for the
    sign-in; that is what every legitimate flow looks like (Azure B2C tenants were 4 of the 19 false
    alarms on the deep-link dev half)."""
    return host is not None and any(
        host == d or host.endswith("." + d) for d in lists()["identity_provider_hosts"]
    )


def _strip_oauth(text: str) -> str:
    """DA5: `auth` is a login word, but inside `oauth` it is the protocol's name."""
    return text.replace("oauth", "o_")


@rule("url.open_redirect", "redirect")
def open_redirect(u: ParsedUrl) -> str | None:
    if _share_dialog(u):
        return None
    for name, _, target in _targets(u):
        if name in lists()["redirect_params"]:
            if name == "redirect_uri" and _idp_host(u.host):
                continue  # url.idp_redirect says it, at a weight that cannot warn alone
            return f"parameter '{name}' sends the visitor to another site ({target.host})"
    return None


@rule("url.idp_redirect", "redirect")
def idp_redirect(u: ParsedUrl) -> str | None:
    """Weak by design (DA5): a sign-in service hands the visitor back to the app that asked, which
    is what consent phishing does too, so it stays visible but cannot warn on its own."""
    if _share_dialog(u) or not _idp_host(u.host):
        return None
    for name, _, target in _targets(u):
        if name == "redirect_uri":
            return f"the sign-in service hands the visitor back to another site ({target.host})"
    return None


@rule("url.encoded_target", "redirect")
def encoded_target(u: ParsedUrl) -> str | None:
    for name, hidden, target in _targets(u):
        if name in lists()["referrer_params"]:
            continue  # DA3: where the visitor came from, not where they are sent
        if hidden:  # the parameter name is free text from the URL: it stays out of the evidence
            return f"{hidden} URL to another site ({target.host})"
    return None


def _brand_named(text: str) -> str | None:
    text = without_accidents(text)
    words = set(_WORD.split(text))
    for b in brands():
        if any(t in words or (len(t) >= 5 and t in text) for t in b.terms):
            return b.name
    return None


@rule("url.credential_bait", "credential", CREDENTIAL_PHISH)
def credential_bait(u: ParsedUrl) -> str | None:
    """A brand and a login word in the path or query of a site the brand does not own."""
    if u.host is None or _official(u):
        return None
    # DA3: share-tracking parameters (utm_medium=twitter) name a brand without meaning it; ignoring
    # them cost 0 of 558 training phishing hits and removed a false alarm on dev
    query = "&".join(f"{k}={v}" for k, v in _params(u) if not k.lower().startswith("utm_"))
    text = _strip_oauth(unquote(f"{u.path}?{query}").lower())
    brand = _brand_named(text)
    keyword = next((k for k in lists()["keywords"] if k in text), None)
    if brand and keyword:
        return f"path or query names {brand} and '{keyword}', on {u.registered_domain or u.host}"
    return None


@rule("url.prefilled_identity", "credential", CREDENTIAL_PHISH)
def prefilled_identity(u: ParsedUrl) -> str | None:
    if u.host is None or _official(u):
        return None
    for name, value in _params(u):
        if name.lower() in lists()["identity_params"] and "@" in value:
            return f"parameter '{name.lower()}' arrives prefilled with an email address"
    return None


@rule("url.login_path", "credential", CREDENTIAL_PHISH)
def login_path(u: ParsedUrl) -> str | None:
    """Weak alone: real sites have login pages too. It matters next to an IP host or a brand."""
    if u.host is None or _official(u):
        return None
    words = lists()["login_words"]
    parts = [p for p in unquote(u.path).lower().split("/") if p]  # `/l%6Fgin` opens /login
    if not parts:
        return None
    stem = parts[-1].rsplit(".", 1)[0]
    if all(w in words for w in stem.split("-")):
        return f"path ends in a login-style page ({stem})"
    if stem == "index" and len(parts) > 1 and parts[-2] in words:
        return f"path ends in a login-style page ({parts[-2]})"
    if any(p.startswith("wp-") for p in parts) and any(w in stem for w in words):
        return "login-style page inside a CMS folder"
    return None


@rule("url.dangerous_scheme", "scheme", MALICIOUS_LINK)
def dangerous_scheme(u: ParsedUrl) -> str | None:
    if u.has(UrlFlag.DANGEROUS_SCHEME):
        return f"{u.scheme}: URLs run or embed content instead of opening a page"
    return None


@rule("url.odd_port", "structure")
def odd_port(u: ParsedUrl) -> str | None:
    if u.port is not None and u.port not in lists()["ordinary_ports"]:
        return f"unusual port {u.port}"
    return None


@rule("url.excessive_length", "structure")
def excessive_length(u: ParsedUrl) -> str | None:
    limit = scoring()["thresholds"]["long_url"]
    if len(u.normalized) >= limit:
        return f"URL is {len(u.normalized)} characters long"
    return None


@rule("url.host_shape", "structure")
def host_shape(u: ParsedUrl) -> str | None:
    if u.host_kind is not HostKind.DOMAIN:
        return None
    t = scoring()["thresholds"]
    labels = (u.registered_domain or "").split(".")
    hyphens = sum(x.count("-") for x in labels if not x.startswith("xn--"))  # punycode's own
    depth = u.subdomain.count(".") + 1 if u.subdomain else 0
    if hyphens >= t["many_hyphens"]:
        return f"{hyphens} hyphens in the registered domain"
    if depth >= t["deep_subdomains"]:
        return f"{depth} subdomain levels"
    return None


@rule("url.parser_tricks", "obfuscation")
def parser_tricks(u: ParsedUrl) -> str | None:
    """Ways of writing a URL that make filters and people read it differently. Double encoding
    counts only in the path, where it hides from path filters: inside a query value it is how a
    sign-in page carries an already-encoded return address (E1: five of the owner's sign-in pages
    were flagged for it). An off-site address hidden that way is url.encoded_target's job."""
    found = [
        text
        for flag, text in _TRICKS.items()
        if u.has(flag) and (flag is not UrlFlag.DOUBLE_ENCODED or _DOUBLE_ENCODED.search(u.path))
    ]
    return "; ".join(found) or None

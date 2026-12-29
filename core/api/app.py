"""FastAPI app. Serve with `python tasks.py serve`: loopback only, no access log.

Controls (SPEC section 9, M1 amendments): bearer token, rate limit, counted body cap per route,
trusted Host header, no CORS, no served docs, a cap on parsers running at once. Nothing here takes
a fetch option: analysis is offline.
"""

import asyncio
import hashlib
import hmac
import json
import logging
import math
import re
import secrets
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import unquote

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine, create_engine, make_url
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from core import hashlists
from core.api.console import mount_console
from core.api.sessions import CODE_SECONDS, SESSION_SECONDS, Caller, ConsoleSessions
from core.brain.run import build_brain
from core.config import Settings, legacy_env_names
from core.contracts import EventSource, VerdictState
from core.db import audit, hosts
from core.db.store import save_analysis, save_email_analysis, save_file_analysis
from core.detection.engine import ENGINE_VERSION, UrlAnalysis, UrlReport
from core.detonate import PageReport, detonate_url, safe_screenshot
from core.detonate.auto import AutoOpener, parse_sources
from core.email import engine as email_engine
from core.email.engine import EmailReport
from core.files.engine import FileReport, analyze_file, wants_reputation
from core.incidents import stored_origin
from core.intel.analyze import analyze_with_intel, link_analyzer
from core.intel.feeds import FEEDS, FeedStore, feed_status
from core.intel.refresh import feed_keys, keep_fresh
from core.intel.registry import build_file_reputation, build_intel
from core.llm.build import build_advisor
from core.log import configure
from core.mailbox.quarantine import MailQuarantineRunner
from core.mailbox.service import MailboxService, combined_status
from core.mailbox.wiring import build_mailboxes, build_quarantine
from core.response import service as response_service
from core.response.routes import build_router as response_router
from core.retro import raise_alerts
from core.urls import popular
from core.urls.parse import ParsedUrl, parse_url

log = logging.getLogger(__name__)
EMAIL_PATH = "/v1/emails/analyze"
FILE_PATH = "/v1/files/analyze"
# how long a finished verdict waits to be stored: the browser gives up after 6 s in all, the agent
# after 90 s, and a file's quarantine can only be proposed for a stored verdict
STORE_URL_SECONDS, STORE_SECONDS = 2.0, 15.0
CONNECT_SECONDS = 5  # for a database that accepts a connection and then says nothing
_MESSAGE_TYPES = ("message/rfc822", "application/octet-stream")


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str


class Skipped(BaseModel):
    provider: str
    reason: str


class UrlAnatomy(BaseModel):
    """How the analysed URL splits into parts, for the console's "anatomy" view. Echoes the caller's
    own input back to them (the password, if any, is never included); nothing here is logged or
    stored."""

    scheme: str
    username: str | None  # the text before "@": often the deception itself (paypal.com@evil.test)
    has_password: bool
    host: str | None
    host_unicode: str | None
    host_kind: str
    subdomain: str
    registered_domain: str | None
    public_suffix: str | None
    private_suffix: bool
    port: int | None
    path: str
    query: str
    fragment: str


class Deeper(BaseModel):
    """DA5 1b: the page behind this browser check is being opened in the sandbox. Ask again after
    `retry_after_s` seconds: the page's own verdict (if graver) is then given back."""

    state: Literal["running"]
    retry_after_s: int


class AnalyzeResponse(UrlReport):
    persisted: bool  # False when storage is off or failed; the verdict still stands
    intel_skipped: list[Skipped]  # providers that were enabled but not asked, and why
    anatomy: UrlAnatomy | None = None  # None when the input could not be parsed as a URL
    deeper: Deeper | None = None  # only for a browser check whose page is being opened now


class PageSummary(BaseModel):
    """What the sandboxed browser saw (D1). Shown to the caller once; not stored."""

    status: str  # ok, partial, dead, error
    error: str | None
    http_status: int | None
    final_url: str
    chain_hosts: list[str]  # hosts of the redirect chain, in order
    title: str
    forms: int
    password_fields: int
    markers: list[str]
    downloads: list[str]  # extensions of downloads the page tried to start (none were kept)
    hosts_contacted: int
    tls_valid_from: int | None
    screenshot_jpeg: str | None  # base64, re-encoded in the parser sandbox
    elapsed_ms: int


class DetonateResponse(AnalyzeResponse):
    page: PageSummary


def anatomy_of(u: ParsedUrl | None) -> UrlAnatomy | None:
    if u is None:
        return None
    return UrlAnatomy(
        scheme=u.scheme, username=u.username, has_password=u.has_password, host=u.host,
        host_unicode=u.host_unicode, host_kind=str(u.host_kind.value), subdomain=u.subdomain,
        registered_domain=u.registered_domain, public_suffix=u.public_suffix,
        private_suffix=u.private_suffix, port=u.port, path=u.path, query=u.query,
        fragment=u.fragment,
    )  # fmt: skip


def page_summary(r: PageReport) -> PageSummary:
    hosts: list[str] = []
    for url in r.chain:
        parsed = parse_url(url)
        host = parsed.host if isinstance(parsed, ParsedUrl) else None
        if host and (not hosts or hosts[-1] != host):
            hosts.append(host)
    return PageSummary(
        status=r.status, error=r.error, http_status=r.http_status, final_url=r.final_url,
        chain_hosts=hosts, title=r.title, forms=len(r.forms),
        password_fields=sum(f.type == "password" for f in r.fields()), markers=list(r.markers),
        downloads=[d.ext for d in r.downloads], hosts_contacted=len(r.hosts),
        tls_valid_from=r.tls.valid_from if r.tls else None,
        screenshot_jpeg=safe_screenshot(r.screenshot), elapsed_ms=r.elapsed_ms,
    )  # fmt: skip


class ProviderHealth(BaseModel):
    provider: str
    sends: str
    breaker: str
    usable: bool


class FeedHealth(BaseModel):
    feed: str
    downloaded: bool
    entries: int
    age_hours: float | None
    stale: bool


class IntelHealth(BaseModel):
    providers: list[ProviderHealth]
    feeds: list[FeedHealth]


class EmailResponse(EmailReport):
    persisted: bool


class FileResponse(FileReport):
    persisted: bool
    action_id: uuid.UUID | None = None  # the pending response the engine proposed, if any
    allow_listed: bool = False  # this exact file was marked "do not flag again" by the user


class FileCheck(BaseModel):
    """What the agent knows about a file it did not send (too big, or not an openable type)."""

    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(max_length=1024)]
    size: Annotated[int, Field(ge=0, le=2**50)]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-fA-F]{64}$")]
    magic: Annotated[str, Field(max_length=16)] | None = None
    origin_host: Annotated[str, Field(max_length=253)] | None = None
    file_ref: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")] | None = None  # the agent's file id


class OverrideRequest(BaseModel):
    """The user chose to continue to a page the extension warned about (decision D5)."""

    model_config = ConfigDict(extra="forbid")

    url: Annotated[str, Field(min_length=1, max_length=8192)]
    minutes: Annotated[int, Field(ge=1, le=60)] = 15
    state: str | None = Field(default=None, max_length=16)  # the verdict that was overridden
    mistake: bool = False  # "this warning was wrong": recorded as a false alarm (H1 B3)


class SessionBody(BaseModel):
    """Console sign-in: a one-time code, or nothing when the API token is in the header."""

    model_config = ConfigDict(extra="forbid")

    code: (
        Annotated[str, Field(min_length=16, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")] | None
    ) = None


class OverrideResponse(BaseModel):
    recorded: bool
    expires_at: datetime
    stored_in: str
    reported_false_alarm: bool = False  # H1 B3: the verdict on this URL is now a false alarm


class BodyLimit:
    """Cap the raw request body by counting it: a Content-Length header can lie or be absent."""

    def __init__(self, app: ASGIApp, default: int, per_path: dict[str, int]) -> None:
        self.app, self.default, self.per_path = app, default, per_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.per_path.get(scope["path"], self.default)
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > limit:
                raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "request body too large")
            return message

        await self.app(scope, counted, send)


class RateLimit:
    # ponytail: one fixed window per process. One local caller today; per-client when that changes.
    def __init__(self, per_minute: int) -> None:
        self.limit = per_minute
        self._lock = threading.Lock()
        self._window, self._used = time.monotonic(), 0

    def __call__(self) -> None:
        with self._lock:
            now = time.monotonic()
            if now - self._window >= 60:
                self._window, self._used = now, 0
            self._used += 1
            if self._used <= self.limit:
                return
            wait = math.ceil(60 - (now - self._window))
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "rate limit", headers={"Retry-After": str(wait)}
        )


def _own_page(request: Request) -> None:
    """Refuse a sign-in sent by a page of another site, before it is counted: browsers let any page
    post to this address (it cannot read the answer) and name the page in Origin. A caller that is
    not a browser sends no Origin."""
    origin, host = request.headers.get("origin"), request.headers.get("host")
    if origin is not None and origin not in (f"http://{host}", f"https://{host}"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "sign in from the console's own page")


def _file_ref(value: str | None) -> str | None:
    """The agent's opaque file id, or None if absent or malformed (then it is just not linked)."""
    return value if value and re.fullmatch(r"[0-9a-f]{32}", value) else None


def _auto_opener(
    settings: Settings,
    db: Engine | None,
    write_audit: Callable[[str, str, dict[str, object]], None],
) -> AutoOpener | None:
    """DA1 P3: the automatic page opener, if LYNCEUS_AUTO_DETONATION names sources and page
    detonation itself is on. Every opening is audited (who: auto; from: browser or mail; how the
    page went; never the address) and stored as an event of its source."""
    sources = parse_sources(settings.auto_detonation)
    if not sources:
        return None
    if not settings.detonation:
        log.warning(
            "LYNCEUS_AUTO_DETONATION is set but LYNCEUS_DETONATION is off: nothing is opened"
        )
        return None

    def open_page(raw: str, start: UrlAnalysis) -> tuple[UrlAnalysis, str]:
        deeper, page = detonate_url(raw, start, auto=True)
        return deeper, page.status

    def record(deeper: UrlAnalysis, source: str, page_status: str) -> None:
        write_audit("url.detonate", "url", {"by": "auto", "from": source, "page": page_status})
        if db is not None:
            kind = EventSource.EMAIL if source == "mail" else EventSource.BROWSER
            save_analysis(db, deeper, kind)

    log.info("pages are opened automatically for: %s", ", ".join(sorted(sources)))
    return AutoOpener(open_page, record, sources=sources)


def _engine(url: str) -> Engine:
    """psycopg waits 130 s for a server that accepts and stays silent (a paused container), unless
    the URL sets `connect_timeout` itself."""
    parsed = make_url(url)
    silent = parsed.get_backend_name() == "postgresql" and "connect_timeout" not in parsed.query
    return create_engine(
        url, pool_pre_ping=True, hide_parameters=True,
        connect_args={"connect_timeout": CONNECT_SECONDS} if silent else {},
    )  # fmt: skip


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    configure(settings.log_level)
    if old := legacy_env_names():  # names only, never values
        log.warning(
            "settings still use the old MIRAGE_ names (%s): rename them to LYNCEUS_", ", ".join(old)
        )
    intel = build_intel(settings)  # None unless the operator named providers; a typo stops start-up
    file_rep = build_file_reputation(settings)  # DA2: None unless LYNCEUS_FILE_REPUTATION is on
    feed_store = FeedStore(settings.data_dir / "feeds")
    feed_names = sorted(settings.intel_enabled() & FEEDS.keys())  # the lists to keep downloaded
    advisor = build_advisor(settings)  # None unless the local model review is on (ADR-023)
    brain = build_brain(settings)  # None unless LYNCEUS_BRAIN is on (AI1): checked findings only

    mailboxes: list[MailboxService] = []  # filled below, once the database exists
    quarantine: list[MailQuarantineRunner] = []  # M6b: at most one, carries out approved mail moves

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        for service in mailboxes:
            service.start()
        for runner in quarantine:
            runner.start()
        refresh = (
            asyncio.create_task(
                keep_fresh(
                    feed_store,
                    feed_names,
                    feed_keys(settings),
                    on_new=partial(raise_alerts, db) if db is not None else None,  # DA5 re-check
                )
            )
            if feed_names
            else None
        )
        yield
        if refresh is not None:
            refresh.cancel()
            await asyncio.gather(refresh, return_exceptions=True)
        await run_in_threadpool(audit_failed_sign_in, stopping=True)
        for runner in quarantine:
            await run_in_threadpool(runner.stop)
        for service in mailboxes:
            await run_in_threadpool(service.stop)
        if opener is not None:
            opener.close()  # pages still waiting are not opened after shutdown
        if intel is not None:
            await intel.aclose()
        if file_rep is not None:
            await file_rep.aclose()
        if advisor is not None:
            await advisor.aclose()
        if brain is not None:
            await brain.aclose()

    app = FastAPI(
        title="Lynceus",
        version=ENGINE_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(
        BodyLimit,
        default=settings.max_body_bytes,
        per_path={
            EMAIL_PATH: settings.max_message_bytes,
            FILE_PATH: settings.max_file_bytes,
        },
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
    token = settings.api_token.get_secret_value().encode() if settings.api_token else None
    db = _engine(settings.database_url.get_secret_value()) if settings.database_url else None
    # a few threads of their own: saves that hang must not use up the ones that answer requests
    store_threads = ThreadPoolExecutor(4, "store")

    async def stored(save: Callable[..., None], *args: object, wait: float = STORE_SECONDS) -> bool:
        """Save one analysis. False when storage is off, fails or is too slow: that must never cost
        the caller the verdict (a slow save may still land after the answer)."""
        if db is None:
            return False
        loop = asyncio.get_running_loop()
        try:
            job = loop.run_in_executor(store_threads, partial(save, db, *args))
            await asyncio.wait_for(job, wait)
            return True
        except TimeoutError:
            log.warning("storage did not answer in time; the verdict was given without it")
        except Exception:
            log.exception("could not persist an analysis")
        return False

    opener = _auto_opener(settings, db, lambda *a: write_audit(*a))  # DA1 P3; None unless enabled
    on_link = (
        (lambda url: opener.consider_link(url, "mail"))
        if opener is not None and "mail" in opener.sources
        else None
    )
    mailboxes.extend(
        build_mailboxes(settings, db, intel, on_link)
    )  # only what the operator enabled
    runner = build_quarantine(mailboxes, db)
    if runner is not None:
        quarantine.append(runner)
    hashlists.configure(settings.data_dir / "hashes")  # known-bad file hashes (offline lookup)
    popular.configure(settings.data_dir / "popular")  # popular domains for look-alike rules (H1 B1)
    hosts.configure(settings.data_dir)  # the keyed-hash key for sealed hosts (ADR-007, H1 A8)
    if db is not None:
        try:
            if sealed := hosts.seal_existing(db):  # values stored in plain text before the upgrade
                log.info("sealed %d stored value(s) that named sites (ADR-007)", sealed)
        except Exception:  # noqa: BLE001  (an old schema: `python tasks.py migrate`, then it runs)
            log.warning("could not seal the stored hosts yet; run the database migration")
    if intel is not None and db is not None:
        for p in intel.providers:
            try:
                audit.record(
                    db,
                    "operator",
                    "intel.enable",
                    "provider",
                    {"provider": p.name, "sends": p.sends.value},
                )
            except Exception:  # noqa: BLE001  (the audit table may not exist yet; the log line remains)
                log.warning("could not write the intelligence audit record")
    bearer = HTTPBearer(auto_error=False)
    limiter = RateLimit(settings.rate_limit_per_minute)
    url_limiter = RateLimit(settings.url_rate_limit_per_minute)
    parser_slots = asyncio.Semaphore(settings.max_concurrent_parsers)

    sessions = ConsoleSessions()

    def is_api_token(credentials: HTTPAuthorizationCredentials | None) -> bool:
        given = credentials.credentials.encode() if credentials else b""
        return token is not None and secrets.compare_digest(given, token)

    def require_token(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> Caller:
        """Who is calling: the agent (the API token) or a console session (H1 A1)."""
        if token is None:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "API token not configured")
        if is_api_token(credentials):
            return "agent"
        if credentials and sessions.valid(credentials.credentials):
            return "console"
        audit_failed_sign_in()
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    def require_agent(caller: Annotated[Caller, Depends(require_token)]) -> None:
        if caller != "agent":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "only the agent may do this")

    failed = {"minute": 0, "more": 0}
    failed_lock = threading.Lock()

    def audit_failed_sign_in(stopping: bool = False) -> None:
        """Failed sign-ins, no token text: the first of a minute is recorded at once, the others of
        that minute as one count, when the next minute has one or the core stops."""
        now = int(time.time() // 60)
        with failed_lock:
            first = not stopping and failed["minute"] != now
            minute, more = failed["minute"], failed["more"]
            if first:
                failed["minute"], failed["more"] = now, 0
            elif stopping:
                failed["more"] = 0
            else:
                failed["more"] += 1
        if more and (first or stopping):
            write_audit("api.auth_failed", "api", {"count": more, "minute": minute * 60})
        if first:
            write_audit("api.auth_failed", "api", {"count": 1, "minute": now * 60})

    def write_audit(action: str, target_type: str, detail: dict[str, object]) -> None:
        try:
            audit.record_anywhere(db, settings.data_dir, "core", action, target_type, detail)
        except Exception:  # noqa: BLE001  (an audit failure must not turn into a sign-in failure)
            log.warning("could not write the %s audit record", action)

    mount_console(app, settings.console_dir)  # only if the console has been built
    app.include_router(
        response_router(db, require_token, RateLimit(settings.rate_limit_per_minute * 5))
    )

    @app.post("/v1/console/code", dependencies=[Depends(require_agent), Depends(limiter)])
    def console_code() -> dict[str, object]:
        """A one-time code for `Lynceus.Agent --open-console`: one console session, for 60 s."""
        code = sessions.new_code()
        if code is None:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many codes outstanding")
        return {"code": code, "expires_in": CODE_SECONDS}

    # its own budget: this route answers callers without a token, so on the shared one any program
    # or web page could have used up what the agent's file checks need
    sign_in_limiter = RateLimit(settings.rate_limit_per_minute)

    @app.post("/v1/console/session", dependencies=[Depends(_own_page), Depends(sign_in_limiter)])
    def console_session(
        body: SessionBody,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> dict[str, object]:
        """Trade a one-time code, or the API token typed at the sign-in screen, for a session."""
        if token is None:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "API token not configured")
        how = "code" if body.code else "token"
        session = (
            sessions.redeem(body.code) if body.code
            else sessions.open() if is_api_token(credentials) else None
        )  # fmt: skip
        if session is None:
            audit_failed_sign_in()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "the code was wrong, used or expired")
        write_audit("console.sign_in", "console", {"with": how})
        return {"token": session, "expires_in": SESSION_SECONDS}

    @app.delete("/v1/console/session")
    def console_sign_out(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> dict[str, bool]:
        if credentials:
            sessions.close(credentials.credentials)
        return {"signed_out": True}

    @app.get("/health")
    def health(
        nonce: Annotated[str | None, Query(pattern=r"^[0-9a-f]{16,64}$")] = None,
    ) -> dict[str, str]:
        """Open to anyone, but it can prove who it is: given a nonce it also returns an HMAC of it
        keyed with the API token. The agent checks that before it sends the token, URLs or files to
        whatever is listening on the port (any local program can bind a port the real core left)."""
        body = {"status": "ok"}
        if nonce is not None and token is not None:
            body["proof"] = hmac.new(token, nonce.encode(), "sha256").hexdigest()
        return body

    @app.post("/v1/urls/analyze", dependencies=[Depends(require_token), Depends(url_limiter)])
    async def analyze(
        request: AnalyzeRequest,
        x_lynceus_source: Annotated[str | None, Header()] = None,
    ) -> AnalyzeResponse:
        analysis, outcome = await analyze_with_intel(request.url, intel)
        # the browser extension says so; anything else is recorded as a plain API call
        source = EventSource.BROWSER if x_lynceus_source == "BROWSER" else EventSource.API
        wait: int | None = None
        if opener is not None and source is EventSource.BROWSER:
            # DA1 P3: an address whose page was opened recently gets that graver verdict back;
            # otherwise a risky one is queued to be opened (this answer does not wait for it).
            # DA5 1b: while that opening runs the answer says when to ask again
            deeper = opener.deeper(analysis)
            if deeper is not None:
                analysis = deeper
            else:
                opener.consider(request.url, analysis, "browser")
                wait = opener.eta(analysis)
        persisted = await stored(save_analysis, analysis, source, wait=STORE_URL_SECONDS)
        skipped = [Skipped(provider=n, reason=why) for n, why in outcome.skipped]
        report = analysis.report().model_dump()
        anatomy = anatomy_of(analysis.url)
        return AnalyzeResponse(
            **report, persisted=persisted, intel_skipped=skipped, anatomy=anatomy,
            deeper=None if wait is None else Deeper(state="running", retry_after_s=wait),
        )  # fmt: skip

    detonate_limiter = RateLimit(settings.detonation_per_minute)

    # the token first: a caller without one must not use up the few openings a minute
    @app.post("/v1/urls/detonate", dependencies=[Depends(require_token), Depends(detonate_limiter)])
    async def detonate(
        request: AnalyzeRequest, caller: Annotated[Caller, Depends(require_token)]
    ) -> DetonateResponse:
        """D1: the URL verdict, then the page opened in the sandboxed browser container, then one
        verdict over both. Off unless LYNCEUS_DETONATION is set: it visits the page from this
        computer's internet connection, so every visit is audited (who asked, how it went; no
        URL)."""
        if not settings.detonation:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "page detonation is off")
        start, outcome = await analyze_with_intel(request.url, intel)
        analysis: UrlAnalysis
        analysis, page = await run_in_threadpool(detonate_url, request.url, start)
        if brain is not None:  # AI1 P2: checked findings only, never lower
            analysis = await brain.page(start, page, analysis)
        await run_in_threadpool(
            write_audit, "url.detonate", "url",
            {"by": "user" if caller == "console" else "agent", "page": page.status},
        )  # fmt: skip
        persisted = await stored(save_analysis, analysis, EventSource.API)
        summary = await run_in_threadpool(page_summary, page)
        return DetonateResponse(
            **analysis.report().model_dump(), persisted=persisted,
            intel_skipped=[Skipped(provider=n, reason=why) for n, why in outcome.skipped],
            anatomy=anatomy_of(analysis.url), page=summary,
        )  # fmt: skip

    @app.get("/v1/mailbox/status", dependencies=[Depends(require_token)])
    def mailbox_status() -> dict[str, object]:
        """Counts and states only: never an address, a subject or a token."""
        return combined_status(mailboxes)

    @app.get("/v1/intel/health", dependencies=[Depends(require_token)])
    def intel_health() -> IntelHealth:
        enabled = settings.intel_enabled() & FEEDS.keys()
        feeds = feed_status(feed_store, enabled, datetime.now(UTC))
        return IntelHealth(
            providers=[ProviderHealth(**h) for h in (intel.health() if intel else [])],
            feeds=[FeedHealth(**f) for f in feeds],
        )

    @app.post(
        EMAIL_PATH,
        dependencies=[Depends(require_token), Depends(limiter)],
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {"message/rfc822": {"schema": {"type": "string", "format": "binary"}}},
            }
        },
    )
    async def analyze_email(request: Request) -> EmailResponse:
        media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if media_type not in _MESSAGE_TYPES:
            raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "send message/rfc822")
        raw = await request.body()
        try:
            await asyncio.wait_for(parser_slots.acquire(), timeout=1.0)
        except TimeoutError:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "all parsers are busy",
                headers={"Retry-After": "2"},
            ) from None
        try:
            links = link_analyzer(intel) if intel is not None else None
            analyze = partial(email_engine.analyze_message, raw, link_analyzer=links)
            analysis = await run_in_threadpool(analyze)
        finally:
            parser_slots.release()
        if advisor is not None:  # advice only, never raises; no parser slot is held while it reads
            analysis = await advisor.advise_message(analysis, raw)
        if brain is not None:  # AI1 P5: checked findings only, never lower
            analysis = await brain.mail(analysis, raw)
        persisted = await stored(save_email_analysis, analysis, EventSource.API)
        return EmailResponse(**analysis.report.model_dump(), persisted=persisted)

    async def _file_verdict(
        name: str,
        size: int,
        sha256: str,
        data: bytes | None,
        magic: str | None,
        host: str | None,
        file_ref: str | None,
        caller: Caller,
    ) -> FileResponse:
        if caller != "agent":
            file_ref = None  # it names a file the agent holds: a console session has none
        reputation = None
        if file_rep is not None and wants_reputation(name):  # DA2, before a parser slot is taken
            digest = (
                await run_in_threadpool(lambda: hashlib.sha256(data).hexdigest())
                if data is not None
                else sha256.lower()
            )
            if not hashlists.hits_for_file(
                "1", {"sha256": digest}
            ):  # the local lists know it: no need
                reputation, outcome = await file_rep.ask(digest)  # only the hash leaves
                await run_in_threadpool(  # storage: never on the event loop
                    write_audit, "file.reputation", "file", {"by": "core", "answer": outcome}
                )
        try:
            await asyncio.wait_for(parser_slots.acquire(), timeout=1.0)
        except TimeoutError:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "all parsers are busy",
                headers={"Retry-After": "2"},
            ) from None
        try:
            analyze = partial(
                analyze_file, name, size, sha256, data, claimed_magic=magic, origin_host=host,
                reputation=reputation,
                origin_lookup=stored_origin(db) if db is not None else None,  # DA5
            )  # fmt: skip
            analysis = await run_in_threadpool(analyze)
        finally:
            parser_slots.release()
        if advisor is not None and data is not None:  # advice only, never raises (see above)
            analysis = await advisor.advise_file(analysis, data)
        persisted = await stored(
            save_file_analysis, analysis,
            EventSource.AGENT if caller == "agent" else EventSource.API,
        )  # fmt: skip
        action_id: uuid.UUID | None = None
        allowed = False
        if persisted and db is not None:
            try:  # proposed only for a stored MALICIOUS verdict of a file not allow-listed
                allowed = await run_in_threadpool(
                    response_service.allow_listed, db, analysis.sha256
                )
                if (
                    file_ref
                    and not allowed
                    and analysis.report.verdict.state is VerdictState.MALICIOUS
                ):
                    action_id = await run_in_threadpool(
                        response_service.create_pending,
                        db, analysis.report.verdict.id, file_ref, analysis.sha256,
                    )  # fmt: skip
            except Exception:  # the verdict stands even if the response could not be recorded
                log.exception("could not record the proposed response")
        return FileResponse(
            **analysis.report.model_dump(),
            persisted=persisted,
            action_id=action_id,
            allow_listed=allowed,
        )

    @app.post(
        FILE_PATH,
        dependencies=[Depends(require_token), Depends(limiter)],
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
                },
            }
        },
    )
    async def analyze_file_bytes(
        request: Request, caller: Annotated[Caller, Depends(require_token)]
    ) -> FileResponse:
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != (
            "application/octet-stream"
        ):
            raise HTTPException(
                status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "send application/octet-stream"
            )
        raw_name = request.headers.get("x-lynceus-name", "")
        name = unquote(raw_name, errors="replace")
        if not raw_name or len(raw_name) > 4096 or len(name) > 1024 or "\x00" in name:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "X-Lynceus-Name is required")
        data = await request.body()
        return await _file_verdict(
            name, len(data), request.headers.get("x-lynceus-sha256", ""), data, None,
            request.headers.get("x-lynceus-origin-host"),
            _file_ref(request.headers.get("x-lynceus-file-id")), caller,
        )  # fmt: skip

    @app.post("/v1/files/check", dependencies=[Depends(require_token), Depends(limiter)])
    async def check_file(
        body: FileCheck, caller: Annotated[Caller, Depends(require_token)]
    ) -> FileResponse:
        return await _file_verdict(
            body.name, body.size, body.sha256, None, body.magic, body.origin_host, body.file_ref,
            caller,
        )  # fmt: skip

    @app.post("/v1/overrides", dependencies=[Depends(require_token), Depends(limiter)])
    async def record_override(body: OverrideRequest) -> OverrideResponse:
        parsed = parse_url(body.url)
        if not isinstance(parsed, ParsedUrl):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "not a URL that can be analysed"
            )
        expires = datetime.now(UTC) + timedelta(minutes=body.minutes)
        detail = {
            "host_tag": hosts.tag(parsed.host), "url_tag": hosts.url_tag(parsed.url_sha256),
            "minutes": body.minutes,
            "overridden_state": body.state, "expires_at": expires.isoformat(),
        }  # fmt: skip
        try:
            where = await run_in_threadpool(
                audit.record_anywhere,
                db,
                settings.data_dir,
                "user",
                "override.grant",
                "url",
                detail,
            )
        except Exception:
            log.exception("could not write the override audit record")
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE, "the override could not be recorded"
            ) from None
        reported = False
        if body.mistake and db is not None:
            try:
                found = await run_in_threadpool(
                    response_service.latest_verdict_for_url, db, parsed.url_sha256
                )
                reported = found is not None and await run_in_threadpool(
                    response_service.give_feedback, db, found, "false_alarm"
                )
            except Exception:  # noqa: BLE001  (the override itself is recorded; this is extra)
                log.warning("could not record the false-alarm report")
        return OverrideResponse(
            recorded=True, expires_at=expires, stored_in=where, reported_false_alarm=reported
        )

    return app


if __name__ == "__main__":  # python -m core.api.app: refresh docs/openapi.json
    schema = create_app(Settings(_env_file=None)).openapi()
    text = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    Path("docs/openapi.json").write_text(text, encoding="utf-8", newline="\n")

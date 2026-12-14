"""
MTProto Proxy Hub - FastAPI Application.
Main entry point with all routes.
"""

import asyncio
import hashlib
import hmac
import ipaddress
import json
import secrets
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from functools import lru_cache
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from config import CONFIG_PATH, config, logger
from database import db
from http_logger import RequestLogger
from i18n import detect_language, get_locale
from models import (
    NoteUpdate,
    ParseLinksRequest,
    ParseLinksResponse,
    PingStatus,
    PinRequest,
    ProxyCreate,
    ProxyListResponse,
    ProxyResponse,
    SortBy,
    StatsResponse,
    VoteRequest,
    VoteResponse,
)
from parser import ProxyLinkParser
from performance import RateLimiter, cache_store
from ping import PingChecker
from security import BlockedHostError, ensure_public_host
from sponsor import SponsorChecker
from telethon_client import TelegramProxyListener

cleanup_task: asyncio.Task | None = None
ping_task: asyncio.Task | None = None
sponsor_task: asyncio.Task | None = None


async def cleanup_worker() -> None:
    """Background worker that removes disliked and old failed proxies periodically."""
    while True:
        try:
            disliked = await db.delete_most_disliked(
                min_dislikes=config.workers.min_dislikes
            )
            if disliked:
                logger.info(
                    "Cleanup: removed {count} proxy(ies) with >= {min_dislikes} dislikes",
                    count=disliked,
                    min_dislikes=config.workers.min_dislikes,
                )
                cache_store.invalidate("proxies")

            failed = await db.delete_old_failed_proxies(days=config.workers.failed_days)
            if failed:
                logger.info(
                    "Cleanup: removed {count} proxy(ies) failed for > {days} days",
                    count=failed,
                    days=config.workers.failed_days,
                )
                cache_store.invalidate("proxies")

            if not disliked and not failed:
                logger.debug("Cleanup cycle: nothing to remove")
        except Exception as exc:
            logger.exception("Cleanup worker failed: {error}", error=exc)
        await asyncio.sleep(config.workers.cleanup_interval_seconds)


async def _check_single_proxy(proxy_id, server, port, secret, proxy_type):
    """Helper to check one proxy."""
    result = await PingChecker.check(server, port, secret, proxy_type)
    await db.update_ping(
        proxy_id=proxy_id,
        ping_ms=result.ping_ms,
        ping_status=result.status,
        tcp_ok=result.tcp_ok,
        dns_ok=result.dns_ok,
        is_fallback=result.is_fallback,
        tcp_ping_ms=result.tcp_ping_ms,
    )
    return result


async def _check_single_sponsor(proxy_id, server, port, secret):
    """Detect the sponsor channel of one proxy and store it."""
    result = await SponsorChecker.check(server, port, secret)
    await db.update_sponsor(
        proxy_id,
        result.ok if result else None,
        result.title if result else None,
    )
    return result


async def sponsor_worker() -> None:
    """Background worker that detects sponsor channels through proxies."""
    while True:
        try:
            if SponsorChecker.available():
                proxies = await db.get_all_for_sponsor()
                semaphore = asyncio.Semaphore(config.sponsor.concurrency)

                async def check(proxy):
                    async with semaphore:
                        return await _check_single_sponsor(*proxy)

                results = await asyncio.gather(*(check(p) for p in proxies))
                checked = sum(result is not None for result in results)
                if checked:
                    logger.info(
                        "Sponsor check: {count} proxy(ies) updated", count=checked
                    )
                    cache_store.invalidate()
        except Exception as exc:
            logger.exception("Sponsor worker failed: {error}", error=exc)
        await asyncio.sleep(config.sponsor.poll_seconds)


async def ping_worker() -> None:
    """Background worker that checks all proxies periodically."""
    import time

    while True:
        try:
            proxies = await db.get_all_for_ping()
            checked = 0
            ok = 0
            warn = 0
            down = 0
            cycle_start = time.monotonic()

            batch_size = config.workers.ping_batch_size
            for i in range(0, len(proxies), batch_size):
                batch = proxies[i : i + batch_size]
                tasks = [
                    _check_single_proxy(proxy_id, server, port, secret, proxy_type)
                    for proxy_id, server, port, secret, proxy_type in batch
                ]
                results = await asyncio.gather(*tasks)

                for result in results:
                    if result.status == PingStatus.OK:
                        ok += 1
                    elif result.status == PingStatus.WARNING:
                        warn += 1
                    else:
                        down += 1
                    checked += 1
                await asyncio.sleep(config.workers.ping_delay_seconds)

            cycle_duration = time.monotonic() - cycle_start
            logger.info(
                "Ping cycle done: {count} checked ({ok} ok, {warn} warn, {down} down) in {duration:.1f}s",
                count=checked,
                ok=ok,
                warn=warn,
                down=down,
                duration=cycle_duration,
            )
        except Exception as exc:
            logger.exception("Ping worker failed: {error}", error=exc)

        await asyncio.sleep(config.workers.ping_interval_seconds)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """Application lifespan: startup and shutdown."""
    global cleanup_task, ping_task, sponsor_task

    await db.connect()
    cleanup_task = asyncio.create_task(cleanup_worker())
    ping_task = asyncio.create_task(ping_worker())
    sponsor_task = asyncio.create_task(sponsor_worker())
    if not SponsorChecker.available():
        logger.info("Sponsor detection is disabled or has no authorized session")

    if config.telegram.enabled:
        await TelegramProxyListener.start()
    else:
        logger.info("Auto-scraper (Telegram listener) is disabled in config")

    yield

    if cleanup_task:
        cleanup_task.cancel()
    if ping_task:
        ping_task.cancel()
    if sponsor_task:
        sponsor_task.cancel()
    if config.telegram.enabled:
        await TelegramProxyListener.stop()
    await db.close()


app = FastAPI(
    title=config.app.title,
    description=config.app.description,
    version=config.app.version,
    lifespan=lifespan,
)

app.add_middleware(RequestLogger)
app.add_middleware(RateLimiter)

static_path = Path(__file__).parent / "static"
static_path.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=static_path), name="static")

templates_path = Path(__file__).parent / "templates"
templates_path.mkdir(exist_ok=True)
templates = Jinja2Templates(directory=templates_path)


@app.middleware("http")
async def i18n_middleware(request: Request, call_next):
    """Detect language and add to request state."""
    request.state.lang = detect_language(request)
    response = await call_next(request)
    if "lang" not in request.cookies:
        response.set_cookie(
            key="lang",
            value=request.state.lang,
            max_age=config.app.lang_cookie_max_age,
            httponly=False,
            samesite=config.app.lang_cookie_samesite,
            secure=request.url.scheme == "https",
        )
    return response


_COOKIE_SECRET_CONTEXT = b"voter-cookie-v1"


@lru_cache(maxsize=1)
def _cookie_secret() -> bytes:
    """Resolve a stable HMAC key for signing voter cookies.

    Uses a dedicated ``secret_key`` when configured. Otherwise a random key is
    persisted under ``data/.voter_secret`` so cookies stay valid across process
    restarts and multiple workers (otherwise every worker would sign with a
    different key and voter de-duplication would silently break).

    The raw material is run through a one-way derivation with a fixed context
    label, so the signing key is domain-separated from its source and is never
    reused verbatim for another purpose (e.g. admin authentication). Cached so
    the key is read once per process and stays stable.
    """
    configured = str(config.app.secret_key or "").strip()
    if configured:
        material = configured.encode()
    else:
        logger.warning(
            "app.secret_key is not set; using a generated voter cookie secret"
        )
        secret_path = Path(config.app.voter_secret_file)
        try:
            material = secret_path.read_bytes()
        except OSError:
            material = b""
        if not material:
            material = secrets.token_bytes(config.app.voter_secret_bytes)
            try:
                secret_path.parent.mkdir(parents=True, exist_ok=True)
                secret_path.write_bytes(material)
                secret_path.chmod(0o600)
            except OSError:
                logger.warning(
                    "Could not persist voter cookie secret; using an ephemeral key"
                )
    return hmac.new(material, _COOKIE_SECRET_CONTEXT, hashlib.sha256).digest()


def _sign_voter_id(voter_id: str) -> str:
    """Sign a voter ID so it cannot be forged or tampered with."""
    signature = hmac.new(
        _cookie_secret(), voter_id.encode(), hashlib.sha256
    ).hexdigest()
    return f"{voter_id}.{signature}"


def _read_voter_id(value: str | None) -> str | None:
    """Validate a signed voter cookie and return the raw voter ID."""
    if not value or "." not in value:
        return None
    voter_id, _, signature = value.rpartition(".")
    if not voter_id:
        return None
    expected = hmac.new(_cookie_secret(), voter_id.encode(), hashlib.sha256).hexdigest()
    return voter_id if hmac.compare_digest(signature, expected) else None


def get_voter_id(request: Request, response: Response) -> str:
    """Get or create a signed voter ID from cookie."""
    voter_id = _read_voter_id(request.cookies.get(config.app.voter_cookie))
    if not voter_id:
        voter_id = str(uuid.uuid4())
        response.set_cookie(
            key=config.app.voter_cookie,
            value=_sign_voter_id(voter_id),
            max_age=config.app.voter_cookie_max_age,
            httponly=True,
            samesite=config.app.voter_cookie_samesite,
            secure=request.url.scheme == "https",
        )
    return voter_id


def require_password(password: str, feature: str) -> None:
    """Validate the admin password using a constant-time comparison."""
    configured = str(config.app.password or "")
    if not configured:
        raise HTTPException(
            status_code=403,
            detail=config.messages.feature_not_configured.format(feature=feature),
        )
    if not secrets.compare_digest(password.encode(), configured.encode()):
        raise HTTPException(status_code=403, detail=config.messages.invalid_password)


def _client_ip(request: Request) -> str:
    """Best-effort client IP for logging who added a proxy.

    Returns the direct peer address. When the peer is a private/loopback
    address it is most likely a reverse proxy, so the first
    ``X-Forwarded-For`` entry is used instead to capture the real client.
    """
    peer = request.client.host if request.client else "unknown"
    try:
        peer_ip = ipaddress.ip_address(peer)
        is_proxy = peer_ip.is_private or peer_ip.is_loopback or peer_ip.is_link_local
    except ValueError:
        is_proxy = False
    if is_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        first = forwarded.split(",", 1)[0].strip()
        if first:
            return first
    return peer


async def _validate_and_create_proxy(
    proxy: ProxyCreate,
    source: str | None = None,
) -> tuple[ProxyResponse | None, str | None]:
    """Validate proxy ping and add it to the database if reachable."""
    try:
        await ensure_public_host(proxy.server)
    except BlockedHostError:
        return None, config.messages.proxy_host_not_allowed

    result = await PingChecker.check(
        proxy.server, proxy.port, proxy.secret, proxy.proxy_type
    )
    if result.status == PingStatus.FAILED:
        return None, config.messages.proxy_failed_ping

    added = await db.add_proxy(proxy)
    if not added:
        return None, config.messages.proxy_already_exists

    logger.info(
        "Proxy {address} added by {source}",
        address=f"{proxy.server}:{proxy.port}",
        source=source or "unknown",
    )

    await db.update_ping(
        proxy_id=added.id,
        ping_ms=result.ping_ms,
        ping_status=result.status,
        tcp_ok=result.tcp_ok,
        dns_ok=result.dns_ok,
        is_fallback=result.is_fallback,
        tcp_ping_ms=result.tcp_ping_ms,
    )
    return ProxyResponse.model_validate(added), None


def _parse_filter(filter: str) -> list[str]:
    """Parse the ``filter`` query parameter into a list of categories.

    Accepts a comma-separated list of ``ok``, ``warn`` and ``down``.
    Defaults to ``ok`` when the parameter is empty or invalid.
    """
    if not filter:
        return ["ok"]
    categories = [part.strip() for part in filter.split(",") if part.strip()]
    valid = {"ok", "warn", "down"}
    categories = [c for c in categories if c in valid]
    return categories or ["ok"]


STATIC_VERSION = int((Path(__file__).parent / "static" / "app.js").stat().st_mtime)


@app.get("/", response_class=HTMLResponse)
async def index(
    request: Request,
    sort: str = "likes",
    filter: str = "ok",
) -> Response:
    """Main page with proxy list."""
    sort_by = SortBy(sort) if sort in [s.value for s in SortBy] else SortBy.LIKES
    filters = _parse_filter(filter)
    cache_key = f"index:{sort}:{filter}"

    cached = cache_store.get(cache_key)
    if cached is not None:
        proxies, total, stats = cached
    else:
        proxies = await db.get_proxies(
            sort_by=sort_by, limit=config.app.page_size, filters=filters
        )
        total = await db.get_total_count()
        stats = await db.get_stats()
        cache_store.set(cache_key, (proxies, total, stats))

    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "proxies": proxies,
            "total": total,
            "sort_by": sort_by.value,
            "filter": filter,
            "stats": stats,
            "t": get_locale(getattr(request.state, "lang", "en")),
            "current_lang": getattr(request.state, "lang", "en"),
            "static_version": STATIC_VERSION,
        },
    )


@app.get("/api/proxies", response_model=ProxyListResponse)
async def list_proxies(
    sort: str = "likes",
    limit: int | None = None,
    offset: int = 0,
    filter: str = "ok",
) -> ProxyListResponse:
    """Get list of proxies."""
    if limit is None:
        limit = config.app.page_size
    sort_by = SortBy(sort) if sort in [s.value for s in SortBy] else SortBy.LIKES
    filters = _parse_filter(filter)
    cache_key = f"proxies:{sort}:{limit}:{offset}:{filter}"

    cached = cache_store.get(cache_key)
    if cached is not None:
        proxies, total = cached
    else:
        proxies = await db.get_proxies(
            sort_by=sort_by, limit=limit, offset=offset, filters=filters
        )
        total = await db.get_total_count()
        cache_store.set(cache_key, (proxies, total))

    return ProxyListResponse(
        proxies=[ProxyResponse.model_validate(p) for p in proxies],
        total=total,
        sort_by=sort_by,
    )


@app.post("/api/proxies", response_model=ProxyResponse | None)
async def add_proxy(request: Request, proxy: ProxyCreate) -> ProxyResponse | dict:
    """Add a single proxy."""
    result, error = await _validate_and_create_proxy(proxy, source=_client_ip(request))
    if error:
        if error == config.messages.proxy_already_exists:
            raise HTTPException(status_code=409, detail=error)
        raise HTTPException(status_code=400, detail=error)
    return result


@app.post("/api/proxies/parse", response_model=ParseLinksResponse)
async def parse_links(data: ParseLinksRequest) -> ParseLinksResponse:
    """Parse proxy links from text."""
    proxies, errors = ProxyLinkParser.parse_text(data.text)
    return ParseLinksResponse(
        parsed=proxies,
        count=len(proxies),
        errors=errors,
    )


@app.post("/api/proxies/bulk")
async def add_bulk(request: Request, data: ParseLinksRequest) -> dict:
    """Parse and add multiple proxies from text concurrently with concurrency limit."""
    proxies, errors = ProxyLinkParser.parse_text(data.text)
    if not proxies:
        return {
            "added": 0,
            "duplicates": 0,
            "errors": errors,
            "results": [],
        }

    semaphore = asyncio.Semaphore(config.workers.check_concurrency)
    source = _client_ip(request)

    async def process_proxy(proxy):
        async with semaphore:
            result, error = await _validate_and_create_proxy(proxy, source=source)
            addr = proxy.server
            if result:
                return "added", addr
            if error == config.messages.proxy_already_exists:
                return "duplicate", addr
            return "failed_checks", addr

    results_raw = await asyncio.gather(*(process_proxy(p) for p in proxies))

    added = 0
    duplicates = 0
    results = []
    for status, addr in results_raw:
        if status == "added":
            added += 1
            results.append({"address": addr, "status": "added"})
        elif status == "duplicate":
            duplicates += 1
            results.append({"address": addr, "status": "duplicate"})
        else:
            results.append({"address": addr, "status": "failed_checks"})

    return {
        "added": added,
        "duplicates": duplicates,
        "errors": errors,
        "results": results,
    }


@app.post("/api/vote", response_model=VoteResponse)
async def vote(
    request: Request,
    response: Response,
    data: VoteRequest,
) -> VoteResponse:
    """Vote on a proxy."""
    voter_id = get_voter_id(request, response)

    proxy = await db.get_proxy(data.proxy_id)
    if not proxy:
        raise HTTPException(status_code=404, detail=config.messages.proxy_not_found)

    result = await db.vote(data.proxy_id, voter_id, data.vote_type)

    if result is None:
        raise HTTPException(status_code=404, detail=config.messages.proxy_not_found)

    likes, dislikes, current_vote = result

    return VoteResponse(
        success=True,
        likes=likes,
        dislikes=dislikes,
        position=-1,
        vote=current_vote,
    )


@app.post("/api/proxies/{proxy_id}/pin")
async def pin_proxy(
    proxy_id: int,
    data: PinRequest,
) -> dict:
    """Pin or unpin a proxy with password authentication."""
    require_password(data.password, "Pin password")

    proxy = await db.get_proxy(proxy_id)
    if not proxy:
        raise HTTPException(status_code=404, detail=config.messages.proxy_not_found)

    await db.set_proxy_pinned(proxy_id, data.pinned)
    return {"success": True, "pinned": data.pinned}


@app.patch("/api/proxies/{proxy_id}/note")
async def update_proxy_note(proxy_id: int, data: NoteUpdate) -> dict:
    """Update or clear a proxy note with admin authentication."""
    require_password(data.password, "Note editing")
    if not await db.get_proxy(proxy_id):
        raise HTTPException(status_code=404, detail=config.messages.proxy_not_found)

    await db.update_proxy_note(proxy_id, data.note)
    return {"success": True, "note": data.note}


@app.get("/api/votes")
async def get_user_votes(
    request: Request,
    response: Response,
) -> dict:
    """Get all user's votes for the current session."""
    voter_id = get_voter_id(request, response)
    votes = await db.get_all_user_votes(voter_id)
    return {"votes": votes}


@app.get("/api/stats", response_model=StatsResponse)
async def get_stats() -> StatsResponse:
    """Get aggregate statistics."""
    stats = await db.get_stats()
    return StatsResponse(**stats)


@app.post("/api/lang")
async def set_language(request: Request, response: Response, lang: str) -> dict:
    """Set user language preference."""
    from i18n import SUPPORTED_LANGUAGES

    if lang not in SUPPORTED_LANGUAGES:
        return {"success": False, "error": "Unsupported language"}

    response.set_cookie(
        key="lang",
        value=lang,
        max_age=config.app.lang_cookie_max_age,
        httponly=False,
        samesite=config.app.lang_cookie_samesite,
        secure=request.url.scheme == "https",
    )
    return {"success": True, "lang": lang}


@app.post("/api/add-proxy")
async def add_proxy_api(request: Request, data: dict) -> dict:
    """Add proxy via API (JSON)."""
    links = data.get("links", "")
    if isinstance(links, str) and links.strip():
        return StreamingResponse(
            stream_proxy_import(links, source=_client_ip(request)),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    if not (data.get("server") and data.get("port") and data.get("secret")):
        return {
            "added": 0,
            "duplicates": 0,
            "errors": [config.messages.no_proxy_data],
        }

    try:
        proxy = ProxyCreate(
            server=data["server"],
            port=int(data["port"]),
            secret=data["secret"],
            proxy_type=data.get("proxy_type", "mtproto"),
            note=data.get("note"),
        )
        _, error = await _validate_and_create_proxy(proxy, source=_client_ip(request))
    except ValueError as e:
        return {"added": 0, "duplicates": 0, "errors": [str(e)]}
    except Exception as e:
        logger.exception("Failed to add proxy through API: {error}", error=e)
        return {"added": 0, "duplicates": 0, "errors": [config.messages.internal_error]}

    if error == config.messages.proxy_already_exists:
        return {"added": 0, "duplicates": 1, "errors": []}
    if error:
        return {"added": 0, "duplicates": 0, "errors": [error]}
    return {"added": 1, "duplicates": 0, "errors": []}


async def stream_proxy_import(text: str, source: str | None = None):
    """Stream import results concurrently — each check yields immediately when done."""
    proxies, errors = ProxyLinkParser.parse_text(text)
    added = 0
    duplicates = 0

    for error in errors:
        yield f"data: {json.dumps({'type': 'error', 'message': error})}\n\n"

    if not proxies:
        yield f"data: {json.dumps({'type': 'done', 'added': added, 'duplicates': duplicates})}\n\n"
        return

    semaphore = asyncio.Semaphore(config.workers.check_concurrency)

    async def process(proxy):
        async with semaphore:
            address = proxy.server
            result, error = await _validate_and_create_proxy(proxy, source=source)
            if result:
                return address, "added"
            if error == config.messages.proxy_already_exists:
                return address, "duplicate"
            return address, "failed_checks"

    for coro in asyncio.as_completed([process(p) for p in proxies]):
        addr, status = await coro
        if status == "added":
            added += 1
        elif status == "duplicate":
            duplicates += 1
        yield f"data: {json.dumps({'type': 'result', 'address': addr, 'status': status})}\n\n"

    yield f"data: {json.dumps({'type': 'done', 'added': added, 'duplicates': duplicates})}\n\n"


@app.post("/api/ping/{proxy_id}")
async def trigger_ping(proxy_id: int) -> dict:
    """Manually trigger ping check for a proxy."""
    proxy = await db.get_proxy(proxy_id)
    if not proxy:
        raise HTTPException(status_code=404, detail=config.messages.proxy_not_found)

    result = await PingChecker.check(
        proxy.server, proxy.port, proxy.secret, proxy.proxy_type
    )
    await db.update_ping(
        proxy_id=proxy_id,
        ping_ms=result.ping_ms,
        ping_status=result.status,
        tcp_ok=result.tcp_ok,
        dns_ok=result.dns_ok,
        is_fallback=result.is_fallback,
        tcp_ping_ms=result.tcp_ping_ms,
    )

    return {
        "ping_ms": result.ping_ms,
        "tcp_ping_ms": result.tcp_ping_ms,
        "status": result.status.value,
        "tcp_ok": result.tcp_ok,
        "dns_ok": result.dns_ok,
        "is_fallback": result.is_fallback,
    }


@app.post("/add", response_class=HTMLResponse)
async def add_proxy_form(
    request: Request,
    server: str = Form(default=""),
    port: int = Form(default=0),
    secret: str = Form(default=""),
    note: str = Form(default=""),
    links: str = Form(default=""),
) -> Response:
    """Add proxy via form submission."""
    added = 0
    duplicates = 0
    errors: list[str] = []
    source = _client_ip(request)

    if links.strip():
        proxies, parse_errors = ProxyLinkParser.parse_text(links)
        errors.extend(parse_errors)

        for proxy in proxies:
            result, error = await _validate_and_create_proxy(proxy, source=source)
            if result:
                added += 1
            elif error == config.messages.proxy_already_exists:
                duplicates += 1
            elif error:
                errors.append(f"{proxy.server}:{proxy.port} - {error}")

    elif server and port and secret:
        try:
            proxy = ProxyCreate(server=server, port=port, secret=secret, note=note)
            result, error = await _validate_and_create_proxy(proxy, source=source)
            if result:
                added += 1
            elif error == config.messages.proxy_already_exists:
                duplicates += 1
            elif error:
                errors.append(error)
        except ValueError as e:
            errors.append(str(e))

    from starlette.responses import RedirectResponse

    message = config.messages.ui_added.format(added=added)
    if duplicates:
        message += config.messages.ui_duplicates_suffix.format(count=duplicates)
    if errors:
        message += config.messages.ui_errors_suffix.format(count=len(errors))

    return RedirectResponse(url=f"/?message={message}", status_code=303)


if __name__ == "__main__":
    import socket

    import uvicorn

    def _local_ip() -> str:
        """Best-effort detection of the machine's primary outbound IP."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"

    def _bind_urls(host: str, port: int) -> list[str]:
        """Build the URLs the app is reachable at, given the bind host."""
        if host in ("0.0.0.0", "::"):
            ip = _local_ip()
            return [f"http://{ip}:{port}", f"http://localhost:{port}"]
        if host in ("127.0.0.1", "localhost", "::1"):
            return [f"http://localhost:{port}"]
        return [f"http://{host}:{port}"]

    bind_host = config.app.host
    bind_port = config.app.port
    urls = _bind_urls(bind_host, bind_port)

    logger.info(
        "Starting {title} v{version} (debug={debug})",
        title=config.app.title,
        version=config.app.version,
        debug=config.app.debug,
    )
    for url in urls:
        logger.info("Listening at {url}", url=url)
    logger.info(
        "Bind: {host}:{port} | Config: {config_path} | DB: {db_path}",
        host=bind_host,
        port=bind_port,
        config_path=str(CONFIG_PATH),
        db_path=str(config.app.database_path),
    )
    logger.info(
        "Workers: ping every {ping_interval}s (timeout {ping_timeout}s, ok<{ok_threshold}ms) | cleanup every {cleanup_interval}s | page_size {page_size}",
        ping_interval=config.workers.ping_interval_seconds,
        ping_timeout=config.ping.timeout_seconds,
        ok_threshold=config.ping.ok_threshold_ms,
        cleanup_interval=config.workers.cleanup_interval_seconds,
        page_size=config.app.page_size,
    )
    logger.info(
        "Telegram auto-scraper: {status} | Channels: {channels}",
        status="ENABLED" if config.telegram.enabled else "DISABLED",
        channels=", ".join(config.telegram.channels)
        if config.telegram.enabled
        else "-",
    )

    uvicorn.run(
        app,
        host=bind_host,
        port=bind_port,
        access_log=False,
        log_config=None,
    )

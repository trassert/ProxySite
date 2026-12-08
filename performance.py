"""
Performance optimizations for high-traffic scenarios.
Includes rate limiting and caching.
"""

import json
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from typing import Any

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from starlette.status import HTTP_429_TOO_MANY_REQUESTS

from config import config, logger


class RateLimiter(BaseHTTPMiddleware):
    """
    Token bucket rate limiter.
    Prevents API abuse and protects against DDoS.
    Uses bounded per-IP deques to avoid unbounded memory growth.
    """

    def __init__(self, app):
        super().__init__(app)
        self.requests: dict[str, deque] = {}
        self.max_clients = config.rate_limit.max_clients
        self.history_maxlen = config.rate_limit.history_maxlen
        self.log_throttle_seconds = config.rate_limit.log_throttle_seconds

    @staticmethod
    def _limits() -> dict[str, int]:
        """Per-IP rate limits (requests per window), read from config."""
        return {
            "/api/vote/": config.rate_limit.limit_vote_get,
            "/api/vote": config.rate_limit.limit_vote_post,
            "/api/proxies": config.rate_limit.limit_proxies,
            "/api/add-proxy": config.rate_limit.limit_add_proxy,
            "/": config.rate_limit.limit_homepage,
        }

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Check rate limit before processing."""
        if not config.rate_limit.enabled:
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path

        limit = None
        for prefix, rate in self._limits().items():
            if path.startswith(prefix) and (
                limit is None or len(prefix) > len(limit[0])
            ):
                limit = (prefix, rate)
        limit = limit[1] if limit else None

        if limit is None:
            return await call_next(request)

        current_time = time.time()
        window_start = current_time - config.rate_limit.window_seconds

        if client_ip not in self.requests:
            if len(self.requests) >= self.max_clients:
                self.requests.pop(next(iter(self.requests)))
            self.requests[client_ip] = deque(maxlen=self.history_maxlen)

        dq = self.requests[client_ip]

        while dq and dq[0] <= window_start:
            dq.popleft()

        if len(dq) >= limit:
            last_log_key = f"ratelog:{client_ip}"
            if cache_store.get(last_log_key) is None:
                logger.warning(
                    "Rate limit exceeded for {client} on {path}",
                    client=client_ip,
                    path=path,
                )
                cache_store.set(
                    last_log_key,
                    current_time,
                    ttl_seconds=self.log_throttle_seconds,
                )

            return Response(
                content=json.dumps({"detail": config.messages.rate_limit_exceeded}),
                status_code=HTTP_429_TOO_MANY_REQUESTS,
                media_type="application/json",
            )

        dq.append(current_time)
        return await call_next(request)


class CacheStore:
    """LRU in-memory cache with size limit and TTL."""

    def __init__(self, maxsize: int | None = None):
        if maxsize is None:
            maxsize = config.cache.maxsize
        self.cache: OrderedDict = OrderedDict()
        self.maxsize = maxsize

    def get(self, key: str) -> Any | None:
        """Get value from cache if not expired."""
        if key in self.cache:
            value, expires_at = self.cache[key]
            if time.time() < expires_at:
                self.cache.move_to_end(key)
                return value
            del self.cache[key]
        return None

    def set(self, key: str, value: Any, ttl_seconds: int | None = None) -> None:
        """Store value with TTL, evicting LRU entry if full."""
        if ttl_seconds is None:
            ttl_seconds = config.cache.ttl_seconds
        if key in self.cache:
            self.cache.move_to_end(key)
        elif len(self.cache) >= self.maxsize:
            self.cache.popitem(last=False)
        self.cache[key] = (value, time.time() + ttl_seconds)

    def invalidate(self, pattern: str = "") -> None:
        """Invalidate cache entries matching pattern."""
        if not pattern:
            self.cache.clear()
        else:
            to_delete = [k for k in self.cache if pattern in k]
            for k in to_delete:
                del self.cache[k]


cache_store = CacheStore()

"""
Security middleware: rate limiting + response security headers.

Rate limiting uses a Redis sliding-window counter keyed by client IP and a
route bucket, so scan-launch and auth endpoints can have tighter limits than
read endpoints. Falls back to allowing the request if Redis is unavailable
(fail-open) rather than taking the whole API down.
"""
import time
import structlog
import redis.asyncio as aioredis
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from app.config import get_settings

logger = structlog.get_logger()
settings = get_settings()

# Per-bucket limits: (max_requests, window_seconds)
RATE_LIMITS = {
    "scan_launch": (10, 60),     # 10 scan launches per minute
    "login":       (8, 60),      # 8 password attempts per minute per address
    "auth":        (20, 60),     # 20 auth calls per minute
    "siege":       (20, 60),     # 20 plan requests per minute (CPU-bound planner)
    "ai":          (10, 60),     # 10 AI assist calls per minute (plus a daily per-org quota)
    "write":       (60, 60),     # 60 writes per minute
    "default":     (120, 60),    # 120 reads per minute
}


# Buckets that must hold even when Redis is down. Everything else fails open
# so a Redis hiccup cannot take the API offline, but a password-guessing limit
# that disappears whenever Redis does is not a limit.
_ALWAYS_LIMITED = {"login"}
_local_hits: dict[str, list[float]] = {}
_LOCAL_MAX_KEYS = 10_000


def _local_allow(key: str, max_req: int, window: int, now: float | None = None) -> bool:
    """In-process sliding window, per worker. Used only as the fallback."""
    now = time.time() if now is None else now
    hits = [t for t in _local_hits.get(key, ()) if t > now - window]
    if len(hits) >= max_req:
        _local_hits[key] = hits
        return False
    hits.append(now)
    if key not in _local_hits and len(_local_hits) >= _LOCAL_MAX_KEYS:
        # Bounded memory: drop the keys with the oldest activity.
        for stale in sorted(_local_hits, key=lambda k: _local_hits[k][-1:] or [0])[:_LOCAL_MAX_KEYS // 10]:
            _local_hits.pop(stale, None)
    _local_hits[key] = hits
    return True


def _too_many(max_req: int, window: int) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={"detail": f"Rate limit exceeded. Max {max_req} requests "
                           f"per {window}s for this endpoint."},
        headers={"Retry-After": str(window)},
    )


def _bucket_for(request: Request) -> str:
    path = request.url.path
    method = request.method
    # Before the scan-launch rule: /api/scans/{id}/siege/plans starts no scan.
    if method == "POST" and (
        path.startswith("/api/siege/") or path.endswith("/siege/plans")
    ):
        return "siege"
    if path.startswith("/api/scans") and method == "POST":
        return "scan_launch"
    if path.startswith("/api/assets") and path.endswith("/scan"):
        return "scan_launch"
    if path.startswith("/api/ai") and method == "POST":
        return "ai"
    if method == "POST" and path.rstrip("/") in ("/api/auth/login", "/api/auth/change-password"):
        return "login"
    if path.startswith("/api/auth") or path.startswith("/api/webhooks"):
        return "auth"
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        return "write"
    return "default"


def _client_ip(request: Request) -> str:
    # X-Forwarded-For is client-controlled unless a proxy we run rewrites it,
    # so it is ignored by default (otherwise rotating the header defeats every
    # limit). Behind N trusted proxies set BULWARK_TRUSTED_PROXY_COUNT=N (the
    # unprefixed TRUSTED_PROXY_COUNT is still read as a fallback): the client
    # address is then the Nth entry from the right — the one our own outermost
    # proxy appended.
    import os
    try:
        hops = int(os.environ.get("BULWARK_TRUSTED_PROXY_COUNT")
                   or os.environ.get("TRUSTED_PROXY_COUNT") or "0")
    except ValueError:
        hops = 0
    if hops > 0:
        parts = [p.strip() for p in (request.headers.get("x-forwarded-for") or "").split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops]
    return request.client.host if request.client else "unknown"


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self._redis = None

    async def _get_redis(self):
        if self._redis is None:
            try:
                self._redis = aioredis.from_url(settings.redis_url)
            except Exception:
                self._redis = None
        return self._redis

    async def dispatch(self, request: Request, call_next):
        # Skip health checks and docs
        if request.url.path in ("/health", "/docs", "/redoc", "/openapi.json"):
            return await call_next(request)

        bucket = _bucket_for(request)
        max_req, window = RATE_LIMITS.get(bucket, RATE_LIMITS["default"])
        ip = _client_ip(request)
        key = f"ratelimit:{bucket}:{ip}"

        r = await self._get_redis()
        counted = False
        if r is not None:
            try:
                now = time.time()
                # Sliding window via sorted set
                async with r.pipeline(transaction=True) as pipe:
                    pipe.zremrangebyscore(key, 0, now - window)
                    pipe.zadd(key, {str(now): now})
                    pipe.zcard(key)
                    pipe.expire(key, window)
                    results = await pipe.execute()
                count = results[2]
                counted = True

                if count > max_req:
                    logger.warning("ratelimit.exceeded", ip=ip, bucket=bucket, count=count)
                    return JSONResponse(
                        status_code=429,
                        content={
                            "detail": f"Rate limit exceeded. Max {max_req} requests "
                                      f"per {window}s for this endpoint.",
                        },
                        headers={"Retry-After": str(window)},
                    )
            except Exception as e:
                # Fail open — don't break the API if Redis hiccups
                logger.debug("ratelimit.redis_error", error=str(e))

        if not counted and bucket in _ALWAYS_LIMITED and not _local_allow(key, max_req, window):
            logger.warning("ratelimit.exceeded", ip=ip, bucket=bucket, fallback="in-process")
            return _too_many(max_req, window)

        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add defensive HTTP response headers to every API response."""

    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        # API responses carry tenant data and must not be stored by a browser
        # or an intermediary. A route that sets its own policy keeps it.
        if request.url.path.startswith("/api/") and "cache-control" not in response.headers:
            response.headers["Cache-Control"] = "no-store"
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains; preload"
            )
        # Strip server identification
        response.headers["Server"] = "Bulwark"
        return response

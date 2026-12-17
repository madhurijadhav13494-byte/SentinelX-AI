from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
import os
import threading
import time

from fastapi import HTTPException, Request, Response, status
import redis
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a rate-limit evaluation."""

    allowed: bool
    limit: int
    remaining: int
    reset_after: int


class RateLimiter:
    """Sliding-window rate limiter backed by Redis with an in-memory fallback."""

    def __init__(self, redis_url: str | None = None) -> None:
        self._redis_url = redis_url if redis_url is not None else os.environ.get("REDIS_URL", "")
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def reset(self) -> None:
        """Clear in-memory rate-limit buckets (useful in tests)."""
        with self._lock:
            self._buckets.clear()

    def check(self, key: str, *, limit: int, window_seconds: int) -> RateLimitResult:
        """Check and record a request against the configured rate limit."""
        if limit <= 0:
            return RateLimitResult(allowed=True, limit=limit, remaining=0, reset_after=0)

        if self._redis_url:
            redis_result = self._check_redis(key, limit=limit, window_seconds=window_seconds)
            if redis_result is not None:
                return redis_result

        return self._check_memory(key, limit=limit, window_seconds=window_seconds)

    def _check_redis(self, key: str, *, limit: int, window_seconds: int) -> RateLimitResult | None:
        client = None
        try:
            client = redis.Redis.from_url(self._redis_url, socket_connect_timeout=1, socket_timeout=1)
            redis_key = f"sentinelx:ratelimit:{key}"
            pipe = client.pipeline()
            pipe.incr(redis_key)
            pipe.ttl(redis_key)
            count, ttl = pipe.execute()
            if count == 1 or ttl < 0:
                client.expire(redis_key, window_seconds)
                ttl = window_seconds
            allowed = int(count) <= limit
            remaining = max(0, limit - int(count))
            return RateLimitResult(
                allowed=allowed,
                limit=limit,
                remaining=remaining,
                reset_after=max(1, int(ttl)),
            )
        except Exception:
            return None
        finally:
            if client is not None:
                client.close()

    def _check_memory(self, key: str, *, limit: int, window_seconds: int) -> RateLimitResult:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                reset_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    reset_after=reset_after,
                )
            bucket.append(now)
            remaining = max(0, limit - len(bucket))
            return RateLimitResult(
                allowed=True,
                limit=limit,
                remaining=remaining,
                reset_after=window_seconds,
            )


_global_rate_limiter = RateLimiter()


def get_rate_limiter() -> RateLimiter:
    """Return the shared RateLimiter instance."""
    return _global_rate_limiter


def rate_limit_dependency(
    *,
    limit: int = 60,
    window_seconds: int = 60,
    scope: str = "api",
) -> Callable[[Request, Response], None]:
    """FastAPI dependency enforcing per-client IP rate limits."""

    def _enforce(request: Request, response: Response) -> None:
        client_ip = request.client.host if request.client else "unknown"
        key = f"{scope}:{client_ip}:{request.url.path}"
        result = get_rate_limiter().check(key, limit=limit, window_seconds=window_seconds)
        response.headers["X-RateLimit-Limit"] = str(result.limit)
        response.headers["X-RateLimit-Remaining"] = str(result.remaining)
        response.headers["X-RateLimit-Reset"] = str(result.reset_after)
        if not result.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; please retry later",
                headers={
                    "Retry-After": str(result.reset_after),
                    "X-RateLimit-Limit": str(result.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(result.reset_after),
                },
            )

    return _enforce


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Global API rate-limiting middleware with stricter limits on auth endpoints."""

    def __init__(
        self,
        app: object,
        *,
        default_limit: int = 240,
        auth_limit: int = 60,
        window_seconds: int = 60,
    ) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self.default_limit = default_limit
        self.auth_limit = auth_limit
        self.window_seconds = window_seconds

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path in {"/health", "/api/v1/health", "/metrics"}:
            return await call_next(request)

        is_auth = request.url.path.startswith("/api/v1/auth")
        limit = int(
            os.environ.get(
                "AUTH_RATE_LIMIT_PER_MINUTE" if is_auth else "API_RATE_LIMIT_PER_MINUTE",
                self.auth_limit if is_auth else self.default_limit,
            )
        )
        client_ip = request.client.host if request.client else "unknown"
        scope = "auth" if is_auth else "api"
        result = get_rate_limiter().check(
            f"{scope}:{client_ip}",
            limit=limit,
            window_seconds=self.window_seconds,
        )
        if not result.allowed:
            return Response(
                content='{"detail":"Rate limit exceeded; please retry later"}',
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                media_type="application/json",
                headers={
                    "Retry-After": str(result.reset_after),
                    "X-RateLimit-Limit": str(result.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(result.reset_after),
                },
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(result.limit)
        response.headers["X-RateLimit-Remaining"] = str(result.remaining)
        response.headers["X-RateLimit-Reset"] = str(result.reset_after)
        return response

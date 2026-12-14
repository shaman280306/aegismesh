"""Lightweight in-memory Token-Bucket Rate Limiter middleware for mutating endpoints."""

import threading
import time
from dataclasses import dataclass

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings

RATE_LIMITED_PATHS = (
    "/api/v1/auth/login",
    "/api/v1/auth/register",
    "/api/v1/authorize",
    "/api/v1/executions",
    "/api/v1/mcp/rpc",
    "/api/v1/mcp/streamable",
    "/api/v1/experiments",
    "/api/v1/rag",
    "/api/v1/a2a",
    "/api/v1/agents",
    "/api/v1/lab",
    "/api/v1/arena",
    "/api/v1/policy-synthesis",
    "/api/v1/transparency",
)


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


class TokenBucketRateLimiter:
    def __init__(self, capacity: int = 120, refill_per_sec: float = 20.0, max_buckets: int = 4096):
        self.capacity = float(capacity)
        self.refill_per_sec = float(refill_per_sec)
        self.max_buckets = int(max_buckets)
        self._lock = threading.Lock()
        self._buckets: dict[str, _Bucket] = {}

    def reset(self, capacity: int | None = None, refill_per_sec: float | None = None) -> None:
        with self._lock:
            self._buckets.clear()
            if capacity is not None:
                self.capacity = float(capacity)
            if refill_per_sec is not None:
                self.refill_per_sec = float(refill_per_sec)

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) >= self.max_buckets and key not in self._buckets:
                stale_keys = sorted(self._buckets.items(), key=lambda kv: kv[1].last_refill)[: max(1, self.max_buckets // 8)]
                for sk, _ in stale_keys:
                    self._buckets.pop(sk, None)
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _Bucket(tokens=self.capacity, last_refill=now)
                self._buckets[key] = bucket
            elapsed = max(0.0, now - bucket.last_refill)
            bucket.tokens = min(self.capacity, bucket.tokens + elapsed * self.refill_per_sec)
            bucket.last_refill = now
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return True, int(bucket.tokens)
            return False, 0


_GLOBAL_LIMITER: TokenBucketRateLimiter | None = None


def get_rate_limiter() -> TokenBucketRateLimiter:
    global _GLOBAL_LIMITER
    if _GLOBAL_LIMITER is None:
        s = get_settings()
        _GLOBAL_LIMITER = TokenBucketRateLimiter(
            capacity=s.rate_limit_capacity,
            refill_per_sec=s.rate_limit_refill_per_sec,
        )
    return _GLOBAL_LIMITER


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and any(
            request.url.path.startswith(p) for p in RATE_LIMITED_PATHS
        ):
            client_host = request.client.host if request.client else "local"
            key = f"{client_host}:{request.url.path}"
            allowed, remaining = get_rate_limiter().allow(key)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "RATE_LIMIT_EXCEEDED",
                        "detail": "Token-bucket rate limit exceeded for mutating control plane endpoint",
                    },
                    headers={"X-RateLimit-Remaining": "0"},
                )
            response = await call_next(request)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
            return response

        return await call_next(request)

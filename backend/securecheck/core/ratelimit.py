"""Redis fixed-window rate limiter.

Fails open (with a log warning) when Redis is unreachable: rate limiting is a
defence-in-depth control and must not take authentication offline. This
trade-off is documented in docs/ARCHITECTURE.md and SECURITY.md.
"""
from __future__ import annotations

import logging
import time

from redis.asyncio import Redis

log = logging.getLogger("securecheck.ratelimit")


class RateLimiter:
    def __init__(self, redis_url: str, enabled: bool = True) -> None:
        self._redis_url = redis_url
        self.enabled = enabled
        self._client: Redis | None = None

    def _get(self) -> Redis:
        if self._client is None:
            self._client = Redis.from_url(self._redis_url, decode_responses=True,
                                          socket_connect_timeout=1.5, socket_timeout=1.5)
        return self._client

    async def hit(self, bucket: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        if not self.enabled:
            return True, 0
        key = f"sc:rl:{bucket}"
        try:
            client = self._get()
            pipe = client.pipeline()
            pipe.incr(key)
            pipe.ttl(key)
            count, ttl = await pipe.execute()
            if int(ttl) < 0:
                await client.expire(key, window_seconds)
                ttl = window_seconds
            if int(count) > limit:
                return False, max(1, int(ttl))
            return True, 0
        except Exception as exc:  # redis down / timeout
            log.warning("rate limiter unavailable, allowing request: %s", type(exc).__name__)
            return True, 0

    async def reset(self, bucket: str) -> None:
        try:
            await self._get().delete(f"sc:rl:{bucket}")
        except Exception:
            pass

    async def close(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None


def now_ts() -> int:
    return int(time.time())

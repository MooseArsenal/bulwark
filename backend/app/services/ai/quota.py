"""
Per-organisation daily quota for AI assist calls.

Enforced server-side with an atomic Redis counter keyed by org and UTC day.
A call reserves its slot BEFORE the model is contacted and the slot is not
handed back on failure, so a client cannot spend unlimited tokens by
triggering calls that error late.

Unlike the request rate limiter, this fails CLOSED: if Redis cannot be
reached the call is refused. Being unable to count is not a reason to let
spend run unbounded — and refusing an optional advisory feature costs nothing.
"""
from datetime import datetime, timezone

_KEY_TTL_SECONDS = 2 * 24 * 3600


class QuotaExceeded(Exception):
    def __init__(self, limit: int):
        super().__init__(f"Daily AI assist quota of {limit} calls reached")
        self.limit = limit


class QuotaUnavailable(Exception):
    """The counter could not be read or written."""


def quota_key(org_id: str, now: datetime | None = None) -> str:
    day = (now or datetime.now(timezone.utc)).strftime("%Y%m%d")
    return f"ai:quota:{org_id}:{day}"


async def reserve(redis, org_id: str, limit: int, now: datetime | None = None) -> int:
    """Take one call from today's quota. Returns how many remain.

    Raises QuotaExceeded when the org has none left (a limit of 0 or less
    means no calls at all), QuotaUnavailable when the counter is unreachable.
    """
    if limit <= 0:
        raise QuotaExceeded(limit)
    key = quota_key(org_id, now)
    try:
        used = int(await redis.incr(key))
        await redis.expire(key, _KEY_TTL_SECONDS)
        if used > limit:
            # Give back the slot this refused call took, so the counter keeps
            # meaning "calls made" and cannot be inflated by retries.
            await redis.decr(key)
    except Exception as exc:
        raise QuotaUnavailable(type(exc).__name__) from exc
    if used > limit:
        raise QuotaExceeded(limit)
    return limit - used


async def remaining(redis, org_id: str, limit: int, now: datetime | None = None) -> int:
    """Calls left today, without consuming one."""
    if limit <= 0:
        return 0
    try:
        raw = await redis.get(quota_key(org_id, now))
    except Exception as exc:
        raise QuotaUnavailable(type(exc).__name__) from exc
    used = int(raw) if raw else 0
    return max(0, limit - used)

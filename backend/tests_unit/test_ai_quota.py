"""Per-org daily quota: atomic, per-org, per-day, and fails closed."""
from datetime import datetime, timezone

import pytest

from app.services.ai import quota

DAY1 = datetime(2026, 12, 16, 23, 59, tzinfo=timezone.utc)
DAY2 = datetime(2026, 12, 17, 0, 1, tzinfo=timezone.utc)


async def test_quota_counts_down_then_refuses(fake_redis):
    assert [await quota.reserve(fake_redis, "org-a", 3, DAY1) for _ in range(3)] == [2, 1, 0]
    with pytest.raises(quota.QuotaExceeded):
        await quota.reserve(fake_redis, "org-a", 3, DAY1)
    # Refused calls do not inflate the counter.
    with pytest.raises(quota.QuotaExceeded):
        await quota.reserve(fake_redis, "org-a", 3, DAY1)
    assert fake_redis.store[quota.quota_key("org-a", DAY1)] == 3
    assert await quota.remaining(fake_redis, "org-a", 3, DAY1) == 0


async def test_quota_is_per_org_and_per_utc_day(fake_redis):
    await quota.reserve(fake_redis, "org-a", 1, DAY1)
    assert await quota.reserve(fake_redis, "org-b", 1, DAY1) == 0     # other org unaffected
    assert await quota.reserve(fake_redis, "org-a", 1, DAY2) == 0     # new day
    assert quota.quota_key("org-a", DAY1) == "ai:quota:org-a:20261216"
    assert fake_redis.ttl[quota.quota_key("org-a", DAY1)] > 24 * 3600  # key expires


@pytest.mark.parametrize("limit", [0, -1])
async def test_zero_quota_means_no_calls(fake_redis, limit):
    with pytest.raises(quota.QuotaExceeded):
        await quota.reserve(fake_redis, "org-a", limit, DAY1)
    assert fake_redis.store == {}
    assert await quota.remaining(fake_redis, "org-a", limit, DAY1) == 0


async def test_quota_fails_closed_when_redis_is_down(fake_redis):
    fake_redis.fail = True
    with pytest.raises(quota.QuotaUnavailable):
        await quota.reserve(fake_redis, "org-a", 5, DAY1)
    with pytest.raises(quota.QuotaUnavailable):
        await quota.remaining(fake_redis, "org-a", 5, DAY1)


def test_default_quota_is_sane():
    from app.config import Settings
    assert 0 < Settings.model_fields["bulwark_ai_daily_quota"].default <= 500

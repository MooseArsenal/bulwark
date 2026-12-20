"""
The Siege Tower planning API with no external service: real router and models
on in-memory SQLite, token verification replaced by a dependency override.
"""
import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.pool import StaticPool

from app.core.auth import get_current_user
from app.database import Base, get_db
from app.models import (
    Asset, AuditLog, Finding, Organisation, Scan, ScanStatus, ScanType, Severity, User,
)
from app.routers import siege as siege_router


@compiles(JSONB, "sqlite")
def _jsonb_as_json(element, compiler, **kw):   # SQLite has no JSONB
    return "JSON"


TABLES = [Organisation.__table__, User.__table__, Asset.__table__, Scan.__table__,
          Finding.__table__, AuditLog.__table__]
ROE = {"objective": "domain_admin", "box_type": "grey"}


class World:
    user_id: str | None = None


@pytest_asyncio.fixture
async def world():
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool,
                                 connect_args={"check_same_thread": False})
    async with engine.begin() as conn:
        await conn.run_sync(lambda c: Base.metadata.create_all(c, tables=TABLES))
    Session = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    w = World()
    w.Session = Session

    async with Session() as db:
        org_a, org_b = Organisation(name="A", slug="a"), Organisation(name="B", slug="b")
        db.add_all([org_a, org_b])
        await db.flush()
        analyst = User(clerk_user_id="u-a", org_id=org_a.id, email="a@a.test", role="analyst")
        viewer = User(clerk_user_id="u-v", org_id=org_a.id, email="v@a.test", role="viewer")
        other = User(clerk_user_id="u-b", org_id=org_b.id, email="b@b.test", role="admin")
        db.add_all([analyst, viewer, other])
        await db.flush()

        def scan(org, user, target, status):
            return Scan(org_id=org.id, created_by_id=user.id, target=target,
                        scan_type=ScanType.FULL, status=status)

        s_a = scan(org_a, analyst, "app.example.com", ScanStatus.COMPLETED)
        s_running = scan(org_a, analyst, "app.example.com", ScanStatus.RUNNING)
        s_b = scan(org_b, other, "b.example.com", ScanStatus.COMPLETED)
        db.add_all([s_a, s_running, s_b])
        await db.flush()
        db.add_all([
            Finding(scan_id=s_a.id, org_id=org_a.id, title="Open port 3306: MySQL",
                    source="nmap", severity=Severity.HIGH, mitre_technique_id="T1595"),
            Finding(scan_id=s_a.id, org_id=org_a.id, title="Sensitive path accessible: /.env",
                    source="exposure_scanner", severity=Severity.CRITICAL,
                    mitre_technique_id="T1552"),
            Finding(scan_id=s_b.id, org_id=org_b.id, title="ORG-B-SECRET-FINDING",
                    source="nmap", severity=Severity.HIGH, mitre_technique_id="T1595"),
        ])
        await db.commit()
        w.analyst, w.viewer, w.other = analyst.id, viewer.id, other.id
        w.org_a = org_a.id
        w.s_a, w.s_running, w.s_b = s_a.id, s_running.id, s_b.id
    w.user_id = w.analyst

    app = FastAPI()
    app.include_router(siege_router.router, prefix="/api")

    async def _db():
        async with Session() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    async def _user():
        async with Session() as session:
            return (await session.execute(
                select(User).where(User.id == w.user_id)
            )).scalar_one()

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_current_user] = _user
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        w.http = client
        yield w
    await engine.dispose()


def _calls(w):
    return [
        ("get", "/api/siege/reference", None),
        ("post", "/api/siege/plans", ROE),
        ("post", f"/api/scans/{w.s_a}/siege/plans", ROE),
    ]


async def _audit_rows(w):
    async with w.Session() as db:
        return list((await db.execute(select(AuditLog))).scalars().all())


# ── Engine not installed ─────────────────────────────────────────

async def test_503_with_a_clear_message_when_engine_missing(world, no_siege_engine):
    for method, url, body in _calls(world):
        resp = await world.http.request(method, url, json=body)
        assert resp.status_code == 503, url
        assert "Siege Tower planning engine is not installed" in resp.json()["detail"]
    assert await _audit_rows(world) == []


async def test_viewer_is_refused_even_when_engine_missing(world, no_siege_engine):
    world.user_id = world.viewer
    for method, url, body in _calls(world):
        resp = await world.http.request(method, url, json=body)
        assert resp.status_code == 403, url


# ── Authorisation and tenancy ────────────────────────────────────

async def test_viewer_role_is_refused(world, siege_engine):
    world.user_id = world.viewer
    for method, url, body in _calls(world):
        assert (await world.http.request(method, url, json=body)).status_code == 403, url


async def test_another_organisations_scan_is_404(world, siege_engine):
    resp = await world.http.post(f"/api/scans/{world.s_b}/siege/plans", json=ROE)
    assert resp.status_code == 404
    assert "ORG-B-SECRET-FINDING" not in resp.text
    # and the same answer as an id that does not exist
    missing = await world.http.post("/api/scans/does-not-exist/siege/plans", json=ROE)
    assert missing.status_code == 404 and missing.json() == resp.json()
    assert await _audit_rows(world) == []


async def test_scan_must_be_completed(world, siege_engine):
    resp = await world.http.post(f"/api/scans/{world.s_running}/siege/plans", json=ROE)
    assert resp.status_code == 400


# ── Happy paths ──────────────────────────────────────────────────

async def test_reference_and_plans(world, siege_engine):
    ref = await world.http.get("/api/siege/reference")
    assert ref.status_code == 200 and ref.json()["engine_available"] is True

    resp = await world.http.post("/api/siege/plans", json=ROE)
    assert resp.status_code == 200
    body = resp.json()
    assert body["result"]["options"] and "scan_context" not in body

    rows = await _audit_rows(world)
    assert [r.action for r in rows] == ["siege.plans"]
    assert rows[0].org_id == world.org_a and rows[0].user_id == world.analyst
    assert set(rows[0].detail) == {"objective", "box_type", "plans_returned", "engine_version"}


async def test_plans_for_scan_carry_only_that_scans_findings(world, siege_engine):
    resp = await world.http.post(f"/api/scans/{world.s_a}/siege/plans", json=ROE)
    assert resp.status_code == 200
    body = resp.json()
    ctx = body["scan_context"]
    assert ctx["scan_id"] == world.s_a and ctx["finding_count"] == 2
    assert {t["technique_id"] for t in ctx["techniques"]} == {"T1552", "T1595"}
    assert body["engine_uses_findings"] is False
    assert "ORG-B-SECRET-FINDING" not in resp.text
    assert all("scan_findings" in s for o in body["result"]["options"] for s in o["steps"])


async def test_invalid_rules_of_engagement_are_422(world, siege_engine):
    for bad in ({"objective": "nope"}, {**ROE, "restrictions": ["no_rules"]},
                {**ROE, "unexpected": 1}, {**ROE, "max_plans": 99}, {}):
        resp = await world.http.post("/api/siege/plans", json=bad)
        assert resp.status_code == 422, bad
    assert await _audit_rows(world) == []


# ── Rate-limit bucket ────────────────────────────────────────────

def test_plan_requests_use_their_own_rate_limit_bucket():
    from app.core.security_middleware import RATE_LIMITS, _bucket_for
    from .conftest import ns

    def bucket(method, path):
        return _bucket_for(ns(method=method, url=ns(path=path)))

    assert bucket("POST", "/api/siege/plans") == "siege"
    assert bucket("POST", "/api/scans/abc/siege/plans") == "siege"
    assert bucket("POST", "/api/scans") == "scan_launch"          # unchanged
    assert bucket("POST", "/api/scans/abc/cancel") == "scan_launch"
    assert "siege" in RATE_LIMITS

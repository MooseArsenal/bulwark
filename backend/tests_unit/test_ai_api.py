"""
The AI assist API, end to end, with no external service.

The real router, real dependencies (except token verification) and real models
run against an in-memory SQLite database; the Anthropic API is a mock transport
behind the real SDK; Redis is an in-memory fake.
"""
import json
from datetime import datetime, timedelta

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
    AIAnnotation, Asset, AssetCredential, AssetType, AuditLog, Finding, FindingStatus,
    Organisation, Scan, ScanStatus, ScanType, Severity, User,
)
from app.routers import ai as ai_router


@compiles(JSONB, "sqlite")
def _jsonb_as_json(element, compiler, **kw):   # SQLite has no JSONB
    return "JSON"


TABLES = [
    Organisation.__table__, User.__table__, Asset.__table__, Scan.__table__,
    Finding.__table__, AuditLog.__table__, AIAnnotation.__table__, AssetCredential.__table__,
]

SECRET_EVIDENCE = (
    "GET / HTTP/1.1\nCookie: sessionid=EVIDENCECOOKIE12345\n"
    "Authorization: Bearer EVIDENCEBEARER1234567890\n\nHTTP/1.1 200 OK\nServer: nginx/1.18.0"
)
TRIAGE_OK = {"groups": [{
    "finding_refs": ["F1", "F2", "F77"], "root_cause": "TRIAGE-ROOT-CAUSE-TEXT",
    "impact_note": "impact", "verdict": "likely_false_positive",
    "verdict_reason": "reason", "confidence": "medium",
}]}
FIX_OK = {"suggestions": [{
    "finding_ref": "F1", "summary": "FIX-SUMMARY-TEXT", "steps": ["one"],
    "example_language": "nginx", "example_code": "add_header X DENY;", "caveats": "c",
}]}
DIFF_OK = {"headline": "DIFF-HEADLINE-TEXT", "narrative": "n"}
AUTH_OK = {
    "auth_type": "header", "header_name": "X-API-Key", "cookie_names": [],
    "how_to_obtain_value": ["Create a token"], "caveats": ["c"],
    "explanation": "AUTH-EXPLANATION-TEXT", "confidence": "high",
}


class World:
    """Ids of the seeded rows, plus who the current caller is."""
    user_id: str | None = None


@pytest_asyncio.fixture
async def world(fake_redis):
    engine = create_async_engine(
        "sqlite+aiosqlite://", poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    async with engine.begin() as conn:
        await conn.run_sync(lambda c: Base.metadata.create_all(c, tables=TABLES))
    Session = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)

    w = World()
    w.Session = Session
    t0 = datetime(2026, 12, 1, 12, 0, 0)

    async with Session() as db:
        org_a = Organisation(name="A", slug="a")
        org_b = Organisation(name="B", slug="b")
        db.add_all([org_a, org_b])
        await db.flush()
        analyst = User(clerk_user_id="u-a", org_id=org_a.id, email="a@a.test", role="analyst")
        viewer = User(clerk_user_id="u-v", org_id=org_a.id, email="v@a.test", role="viewer")
        other = User(clerk_user_id="u-b", org_id=org_b.id, email="b@b.test", role="admin")
        db.add_all([analyst, viewer, other])
        asset = Asset(org_id=org_a.id, name="app", target="app.example.com",
                      asset_type=AssetType.DOMAIN)
        asset2 = Asset(org_id=org_a.id, name="other", target="other.example.com",
                       asset_type=AssetType.DOMAIN)
        db.add_all([asset, asset2])
        await db.flush()

        def scan(org, user, asset_id, target, status, when):
            return Scan(org_id=org.id, asset_id=asset_id, created_by_id=user.id, target=target,
                        scan_type=ScanType.FULL, status=status, created_at=when)

        s_old = scan(org_a, analyst, asset.id, "app.example.com", ScanStatus.COMPLETED, t0)
        s_new = scan(org_a, analyst, asset.id, "app.example.com", ScanStatus.COMPLETED,
                     t0 + timedelta(days=1))
        s_running = scan(org_a, analyst, asset.id, "app.example.com", ScanStatus.RUNNING,
                         t0 + timedelta(days=2))
        s_other_asset = scan(org_a, analyst, asset2.id, "other.example.com",
                             ScanStatus.COMPLETED, t0)
        s_empty = scan(org_a, analyst, asset2.id, "other.example.com", ScanStatus.COMPLETED,
                       t0 + timedelta(days=3))
        s_b = scan(org_b, other, None, "b.example.com", ScanStatus.COMPLETED, t0)
        db.add_all([s_old, s_new, s_running, s_other_asset, s_empty, s_b])
        await db.flush()

        def finding(s, title, sev, fp, **kw):
            return Finding(scan_id=s.id, org_id=s.org_id, title=title, source="header_scanner",
                           severity=sev, fingerprint=fp, evidence=SECRET_EVIDENCE,
                           description="desc", remediation="fix it", **kw)

        f_fixed = finding(s_old, "Open port 3306: MySQL", Severity.HIGH, "fp-mysql")
        f_old_open = finding(s_old, "Missing header: CSP", Severity.MEDIUM, "fp-csp")
        f1 = finding(s_new, "Missing header: CSP", Severity.MEDIUM, "fp-csp",
                     notes="ANALYST-NOTES", assigned_to="bob", raw_output="RAW-OUTPUT")
        f2 = finding(s_new, "Sensitive path accessible: /.env", Severity.CRITICAL, "fp-env")
        f_other = finding(s_other_asset, "Other", Severity.LOW, "fp-other")
        f_b = finding(s_b, "Org B finding", Severity.HIGH, "fp-b")
        db.add_all([f_fixed, f_old_open, f1, f2, f_other, f_b])
        await db.commit()

        w.org_a, w.org_b = org_a.id, org_b.id
        w.analyst, w.viewer, w.other = analyst.id, viewer.id, other.id
        w.asset = asset.id
        w.s_old, w.s_new, w.s_running = s_old.id, s_new.id, s_running.id
        w.s_other_asset, w.s_empty, w.s_b = s_other_asset.id, s_empty.id, s_b.id
        w.f1, w.f2, w.f_fixed, w.f_b = f1.id, f2.id, f_fixed.id, f_b.id
    w.user_id = w.analyst

    app = FastAPI()
    app.include_router(ai_router.router, prefix="/api/ai")

    async def _db():
        # Same commit/rollback contract as app.database.get_db.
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

    async def _redis():
        return fake_redis

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_current_user] = _user
    app.dependency_overrides[ai_router.get_ai_redis] = _redis
    w.app = app
    w.redis = fake_redis
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        w.http = client
        yield w
    await engine.dispose()


async def _rows(w, model):
    async with w.Session() as db:
        return list((await db.execute(select(model))).scalars().all())


async def _finding_snapshot(w):
    columns = [c.name for c in Finding.__table__.columns]
    return {f.id: {c: getattr(f, c) for c in columns} for f in await _rows(w, Finding)}


def _post_calls(w):
    return [
        ("post", f"/api/ai/scans/{w.s_new}/triage", None),
        ("post", f"/api/ai/findings/{w.f1}/fix", {"stack_hint": "nginx"}),
        ("post", f"/api/ai/scans/{w.s_new}/diff-narrative", None),
        ("post", "/api/ai/auth-helper", {"description": "Login with a form, get a cookie."}),
    ]


# ── Off by default ───────────────────────────────────────────────

async def test_everything_is_503_and_silent_when_not_configured(world, ai_off):
    for method, url, body in _post_calls(world):
        resp = await world.http.request(method, url, json=body)
        assert resp.status_code == 503, url
        assert "AI assist is not configured" in resp.json()["detail"]
    assert ai_off.requests == []                    # no call to Anthropic
    assert world.redis.store == {}                  # no quota spent
    assert await _rows(world, AIAnnotation) == []

    status = (await world.http.get("/api/ai/status")).json()
    assert status["enabled"] is False and status["model"] is None


@pytest.mark.parametrize("key, enabled", [("", True), ("some-key", False)])
async def test_key_alone_or_flag_alone_is_not_enough(world, ai_off, monkeypatch, key, enabled):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "anthropic_api_key", key)
    monkeypatch.setattr(get_settings(), "bulwark_ai_enabled", enabled)
    resp = await world.http.post(f"/api/ai/scans/{world.s_new}/triage")
    assert resp.status_code == 503
    assert ai_off.requests == []


# ── Authentication and org scoping ───────────────────────────────

async def test_every_endpoint_requires_authentication(world, ai_on):
    del world.app.dependency_overrides[get_current_user]    # use the real dependency
    calls = _post_calls(world) + [
        ("get", "/api/ai/status", None),
        ("get", f"/api/ai/scans/{world.s_new}/triage", None),
        ("get", f"/api/ai/findings/{world.f1}/fix", None),
    ]
    for method, url, body in calls:
        resp = await world.http.request(method, url, json=body)
        assert resp.status_code == 401, url
    assert ai_on.requests == []


def test_every_route_depends_on_user_and_org():
    """Structural: no AI route can be added without auth + org resolution."""
    from app.core.auth import get_current_org
    for route in ai_router.router.routes:
        deps = {d.call for d in route.dependant.dependencies}
        nested = {s.call for d in route.dependant.dependencies for s in d.dependencies}
        assert get_current_org in deps, route.path
        assert get_current_user in deps | nested, route.path


async def test_other_orgs_scans_and_findings_are_404(world, ai_on):
    ai_on.respond(TRIAGE_OK)
    for method, url, body in [
        ("post", f"/api/ai/scans/{world.s_b}/triage", None),
        ("get", f"/api/ai/scans/{world.s_b}/triage", None),
        ("post", f"/api/ai/findings/{world.f_b}/fix", None),
        ("get", f"/api/ai/findings/{world.f_b}/fix", None),
        ("post", f"/api/ai/scans/{world.s_b}/diff-narrative", None),
        ("post", f"/api/ai/scans/{world.s_new}/diff-narrative", {"base_scan_id": world.s_b}),
        ("post", "/api/ai/scans/does-not-exist/triage", None),
    ]:
        resp = await world.http.request(method, url, json=body)
        assert resp.status_code == 404, url
    assert ai_on.requests == []                     # nothing about org B was sent
    assert world.redis.store == {}                  # and no quota was spent


async def test_annotations_are_not_visible_across_orgs(world, ai_on):
    ai_on.respond(TRIAGE_OK)
    assert (await world.http.post(f"/api/ai/scans/{world.s_new}/triage")).status_code == 200
    world.user_id = world.other                      # now a user of org B
    assert (await world.http.get(f"/api/ai/scans/{world.s_new}/triage")).status_code == 404


async def test_viewers_cannot_spend_quota(world, ai_on):
    world.user_id = world.viewer
    for method, url, body in _post_calls(world):
        assert (await world.http.request(method, url, json=body)).status_code == 403, url
    assert ai_on.requests == []


# ── 1. Triage ────────────────────────────────────────────────────

async def test_triage_stores_an_annotation_and_leaves_findings_untouched(world, ai_on):
    ai_on.respond(TRIAGE_OK)
    before = await _finding_snapshot(world)

    resp = await world.http.post(f"/api/ai/scans/{world.s_new}/triage")
    assert resp.status_code == 200, resp.text
    body = resp.json()

    # Advice, labelled as such; ids are real ids of THIS scan only.
    assert body["ai_generated"] is True and "not a scanner result" in body["disclaimer"]
    group = body["result"]["groups"][0]
    assert set(group["finding_ids"]) == {world.f1, world.f2}
    assert body["result"]["dropped_references"] == 1          # "F77" was invented
    assert group["verdict"] == "likely_false_positive"

    # The scanner's rows are byte-for-byte what they were: nothing deleted,
    # no severity or status changed — even for the "false positive" verdict.
    after = await _finding_snapshot(world)
    assert after == before
    assert after[world.f2]["severity"] == Severity.CRITICAL
    assert after[world.f1]["status"] == FindingStatus.OPEN

    stored = await _rows(world, AIAnnotation)
    assert len(stored) == 1
    assert (stored[0].org_id, stored[0].scan_id, stored[0].feature) == (
        world.org_a, world.s_new, "triage")
    assert (stored[0].input_tokens, stored[0].output_tokens) == (123, 45)

    # And it can be read back without another model call.
    calls = len(ai_on.requests)
    again = await world.http.get(f"/api/ai/scans/{world.s_new}/triage")
    assert again.status_code == 200 and again.json()["annotation_id"] == body["annotation_id"]
    assert len(ai_on.requests) == calls


async def test_request_sent_for_triage_is_redacted_and_minimal(world, ai_on):
    ai_on.respond(TRIAGE_OK)
    await world.http.post(f"/api/ai/scans/{world.s_new}/triage")
    sent = ai_on.last_raw
    for gone in ("EVIDENCECOOKIE12345", "EVIDENCEBEARER1234567890", "ANALYST-NOTES",
                 "RAW-OUTPUT", world.f1, world.f2, world.org_a, "a@a.test"):
        assert gone not in sent, gone
    assert "Org B finding" not in sent and "Open port 3306" not in sent   # other scans
    assert "tools" not in ai_on.last
    assert "nginx/1.18.0" in sent


async def test_triage_needs_a_completed_scan_with_findings(world, ai_on):
    assert (await world.http.post(f"/api/ai/scans/{world.s_running}/triage")).status_code == 409
    assert (await world.http.post(f"/api/ai/scans/{world.s_empty}/triage")).status_code == 409
    assert (await world.http.get(f"/api/ai/scans/{world.s_old}/triage")).status_code == 404
    assert ai_on.requests == [] and world.redis.store == {}


# ── 2. Fix ───────────────────────────────────────────────────────

async def test_fix_suggestion_for_one_finding(world, ai_on):
    ai_on.respond(FIX_OK)
    before = await _finding_snapshot(world)
    resp = await world.http.post(f"/api/ai/findings/{world.f1}/fix", json={"stack_hint": "k8s"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["finding_id"] == world.f1 and body["ai_generated"] is True
    assert body["result"]["suggestions"][0]["finding_id"] == world.f1
    assert body["result"]["detected_stack"] == ["nginx"]
    assert await _finding_snapshot(world) == before
    # The scanner's own remediation text is not overwritten.
    assert before[world.f1]["remediation"] == "fix it"

    sent = json.loads(ai_on.last_user_text.split("<untrusted_data>")[1].split("</untrusted_data>")[0])
    assert len(sent["findings"]) == 1 and sent["user_stack_hint"] == "k8s"
    assert (await world.http.get(f"/api/ai/findings/{world.f1}/fix")).status_code == 200
    assert (await world.http.get(f"/api/ai/findings/{world.f2}/fix")).status_code == 404


# ── 3. Diff ──────────────────────────────────────────────────────

async def test_diff_is_computed_by_the_server_not_the_model(world, ai_on):
    ai_on.respond(DIFF_OK)
    resp = await world.http.post(f"/api/ai/scans/{world.s_new}/diff-narrative")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["base_scan_id"], body["head_scan_id"]) == (world.s_old, world.s_new)
    assert body["diff"]["counts"] == {"new": 1, "fixed": 1, "still_open": 1}
    assert [f["id"] for f in body["diff"]["new"]] == [world.f2]
    assert [f["id"] for f in body["diff"]["fixed"]] == [world.f_fixed]
    assert body["result"] == {"headline": "DIFF-HEADLINE-TEXT", "narrative": "n"}

    sent = json.loads(ai_on.last_user_text.split("<untrusted_data>")[1].split("</untrusted_data>")[0])
    assert sent["counts"] == {"new": 1, "fixed": 1, "still_open": 1}

    explicit = await world.http.post(
        f"/api/ai/scans/{world.s_new}/diff-narrative", json={"base_scan_id": world.s_old})
    assert explicit.status_code == 200
    assert explicit.json()["diff"] == body["diff"]


async def test_diff_refuses_unrelated_or_unfinished_scans(world, ai_on):
    url = f"/api/ai/scans/{world.s_new}/diff-narrative"
    assert (await world.http.post(url, json={"base_scan_id": world.s_other_asset})).status_code == 400
    assert (await world.http.post(url, json={"base_scan_id": world.s_new})).status_code == 400
    assert (await world.http.post(url, json={"base_scan_id": world.s_running})).status_code == 409
    # The oldest scan has nothing earlier to compare with.
    assert (await world.http.post(f"/api/ai/scans/{world.s_old}/diff-narrative")).status_code == 404
    assert ai_on.requests == [] and world.redis.store == {}


# ── 4. Auth helper ───────────────────────────────────────────────

async def test_auth_helper_only_proposes(world, ai_on):
    ai_on.respond(AUTH_OK)
    scans_before = len(await _rows(world, Scan))
    resp = await world.http.post("/api/ai/auth-helper", json={
        "description": "API uses a static key in a header. My key is api_key=REALKEY1234567",
        "login_form_html": '<form><input name="k" value="FORMVALUE-SECRET"></form>',
    })
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["result"]["proposed_config"] == {"auth_type": "header", "header_name": "X-API-Key"}
    assert "secret" not in json.dumps(body["result"]["proposed_config"])
    assert body["ai_generated"] is True

    assert "REALKEY1234567" not in ai_on.last_raw and "FORMVALUE-SECRET" not in ai_on.last_raw
    # Nothing stored, no credential created, no scan started.
    assert await _rows(world, AIAnnotation) == []
    assert await _rows(world, AssetCredential) == []
    assert len(await _rows(world, Scan)) == scans_before
    audit = (await _rows(world, AuditLog))[-1]
    assert audit.action == "ai.auth_helper"
    assert "REALKEY" not in json.dumps(audit.detail) and "static key" not in json.dumps(audit.detail)


# ── Input limits ─────────────────────────────────────────────────

@pytest.mark.parametrize("url_key, body", [
    ("auth", {"description": "x" * 4001}),
    ("auth", {"description": "ok description", "login_form_html": "x" * 20001}),
    ("auth", {"description": "short"}),
    ("auth", {}),
    ("auth", {"description": "ok description", "secret": "should-not-be-accepted"}),
    ("fix", {"stack_hint": "x" * 201}),
    ("fix", {"stack_hint": "ok", "severity": "INFO"}),
    ("diff", {"base_scan_id": "x" * 65}),
])
async def test_oversized_or_unexpected_input_is_rejected(world, ai_on, url_key, body):
    url = {"auth": "/api/ai/auth-helper", "fix": f"/api/ai/findings/{world.f1}/fix",
           "diff": f"/api/ai/scans/{world.s_new}/diff-narrative"}[url_key]
    resp = await world.http.post(url, json=body)
    assert resp.status_code == 422
    assert ai_on.requests == [] and world.redis.store == {}


# ── Quota ────────────────────────────────────────────────────────

async def test_daily_quota_is_enforced_per_org(world, ai_on, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "bulwark_ai_daily_quota", 2)
    ai_on.respond(TRIAGE_OK)
    url = f"/api/ai/scans/{world.s_new}/triage"
    assert (await world.http.post(url)).status_code == 200
    assert (await world.http.get("/api/ai/status")).json()["remaining_today"] == 1
    assert (await world.http.post(url)).status_code == 200
    third = await world.http.post(url)
    assert third.status_code == 429 and "quota" in third.json()["detail"].lower()
    assert len(ai_on.requests) == 2                 # the third never reached the API

    # Any feature counts against the same quota ...
    assert (await world.http.post("/api/ai/auth-helper",
                                  json={"description": "some login flow"})).status_code == 429
    # ... and the refusal is on the audit trail.
    outcomes = [a.detail["outcome"] for a in await _rows(world, AuditLog)]
    assert outcomes == ["ok", "ok", "quota_exceeded", "quota_exceeded"]

    # Another organisation still has its own allowance.
    world.user_id = world.other
    assert (await world.http.post(f"/api/ai/scans/{world.s_b}/triage")).status_code == 200


async def test_quota_fails_closed_when_it_cannot_be_checked(world, ai_on):
    world.redis.fail = True
    resp = await world.http.post(f"/api/ai/scans/{world.s_new}/triage")
    assert resp.status_code == 503 and "unavailable" in resp.json()["detail"]
    assert ai_on.requests == []


# ── Audit ────────────────────────────────────────────────────────

async def test_each_call_writes_an_audit_row_with_usage_and_no_content(world, ai_on):
    ai_on.respond(TRIAGE_OK)
    await world.http.post(f"/api/ai/scans/{world.s_new}/triage")
    rows = await _rows(world, AuditLog)
    assert len(rows) == 1
    row = rows[0]
    assert (row.org_id, row.user_id, row.action) == (world.org_a, world.analyst, "ai.triage")
    assert (row.resource_type, row.resource_id) == ("scan", world.s_new)
    assert row.detail == {
        "feature": "triage", "outcome": "ok", "model": "claude-opus-5-5",
        "input_tokens": 123, "output_tokens": 45,
        "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
        "request_id": "req_test", "findings_sent": 2, "findings_omitted": 0,
    }
    flat = json.dumps(row.detail)
    for content in ("TRIAGE-ROOT-CAUSE-TEXT", "Missing header", "EVIDENCE", "nginx"):
        assert content not in flat


# ── Failure isolation ────────────────────────────────────────────

@pytest.mark.parametrize("how, reason", [
    ("500", "api_status"), ("refusal", "refusal"), ("max_tokens", "truncated"),
    ("garbage", "invalid_output"), ("timeout", "timeout"),
])
async def test_model_failures_are_503_audited_and_harmless(world, ai_on, how, reason):
    if how == "500":
        ai_on.respond({"type": "error", "error": {"type": "api_error", "message": "x"}}, status=500)
    elif how == "timeout":
        import httpx2
        ai_on.raise_exc = httpx2.ReadTimeout("slow")
    elif how == "garbage":
        ai_on.respond("not json at all")
    else:
        ai_on.respond("", stop_reason=how)
    before = await _finding_snapshot(world)

    resp = await world.http.post(f"/api/ai/scans/{world.s_new}/triage")
    assert resp.status_code == 503
    assert resp.json()["detail"] == (
        "AI assist is temporarily unavailable. Scan results are unaffected.")

    assert await _finding_snapshot(world) == before
    assert await _rows(world, AIAnnotation) == []           # nothing half-stored
    audit = await _rows(world, AuditLog)
    assert [a.detail["outcome"] for a in audit] == [reason]

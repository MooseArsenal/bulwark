"""
Local sign-in sessions, end to end, with no external service.

The real auth router and the real get_current_user run against an in-memory
SQLite database. These pin down the properties that make the built-in
sign-in safe to leave as the default:

  * the session reaches the browser only as an HttpOnly, SameSite=Strict cookie;
  * a cookie alone cannot change anything (CSRF header required);
  * a one-time password only buys the right to replace it;
  * changing a password ends every session issued for the old one;
  * the password-guessing limit holds without Redis.
"""
import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.core import local_auth, security_middleware
from app.core.auth import get_current_user
from app.core.local_auth import SESSION_COOKIE, hash_password
from app.database import get_db
from app.models import Organisation, User
from app.routers import auth as auth_router

@compiles(JSONB, "sqlite")
def _jsonb_as_json(element, compiler, **kw):   # SQLite has no JSONB
    return "JSON"


EMAIL = "admin@bulwark.local"
FIRST = "one-time-Password-1"
SECOND = "a-much-better-passphrase"
CSRF = {"X-Bulwark-CSRF": "1"}


@pytest_asyncio.fixture
async def ctx(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "auth_mode", "local")
    monkeypatch.setattr(settings, "secret_key", "k9" * 24)
    monkeypatch.setattr(settings, "environment", "development")

    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool,
                                 connect_args={"check_same_thread": False})
    async with engine.begin() as conn:
        await conn.run_sync(lambda c: Organisation.__table__.create(c))
        await conn.run_sync(lambda c: User.__table__.create(c))
    Session = async_sessionmaker(engine, expire_on_commit=False)
    async with Session() as db:
        org = Organisation(name="Default", slug="default")
        db.add(org)
        await db.flush()
        db.add(User(clerk_user_id=f"local:{EMAIL}", org_id=org.id, email=EMAIL,
                    name="Admin", role="admin", password_hash=hash_password(FIRST),
                    must_change_password=False))
        await db.commit()

    app = FastAPI()
    app.include_router(auth_router.router, prefix="/api/auth")

    @app.get("/api/probe")
    async def read(user: User = Depends(get_current_user)):
        return {"email": user.email}

    @app.post("/api/probe")
    async def write(user: User = Depends(get_current_user)):
        return {"wrote": True}

    async def _db():
        async with Session() as s:
            yield s
    app.dependency_overrides[get_db] = _db

    def client():
        return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")

    async def set_flag(value: bool):
        from sqlalchemy import update
        async with Session() as s:
            await s.execute(update(User).values(must_change_password=value))
            await s.commit()

    yield type("Ctx", (), {"client": staticmethod(client), "settings": settings,
                           "set_flag": staticmethod(set_flag)})
    await engine.dispose()


async def _login(c, password=FIRST):
    return await c.post("/api/auth/login", json={"email": EMAIL, "password": password})


async def test_login_sets_an_httponly_strict_cookie(ctx):
    async with ctx.client() as c:
        r = await _login(c)
        assert r.status_code == 200 and r.json()["must_change_password"] is False
        cookie = r.headers["set-cookie"]
        assert cookie.startswith(f"{SESSION_COOKIE}=")
        low = cookie.lower()
        assert "httponly" in low and "samesite=strict" in low and "path=/" in low
        assert "secure" not in low                      # plain http, development
        assert (await c.get("/api/auth/me")).json()["user"]["email"] == EMAIL


async def test_cookie_is_marked_secure_in_production(ctx, monkeypatch):
    monkeypatch.setattr(ctx.settings, "environment", "production")
    async with ctx.client() as c:
        assert "secure" in (await _login(c)).headers["set-cookie"].lower()


async def test_the_default_admin_address_can_sign_in(ctx):
    """admin@bulwark.local is a reserved domain; login must not reject it as
    'not an e-mail address', or a fresh install is locked out."""
    assert ctx.settings.bootstrap_admin_email == EMAIL
    async with ctx.client() as c:
        assert (await _login(c)).status_code == 200
        r = await c.post("/api/auth/login", json={"email": f"  {EMAIL.upper()} ", "password": FIRST})
        assert r.status_code == 200


async def test_wrong_password_and_unknown_user_look_the_same(ctx):
    async with ctx.client() as c:
        a = await _login(c, "wrong-password-here")
        b = await c.post("/api/auth/login", json={"email": "nobody@x.io", "password": FIRST})
        assert a.status_code == b.status_code == 401 and a.json() == b.json()
        assert "set-cookie" not in a.headers


async def test_a_cookie_alone_cannot_change_anything(ctx):
    async with ctx.client() as c:
        await _login(c)
        assert (await c.get("/api/probe")).status_code == 200       # reads are fine
        r = await c.post("/api/probe")
        assert r.status_code == 403 and r.json()["detail"] == "Missing CSRF header"
        assert (await c.post("/api/probe", headers=CSRF)).status_code == 200


async def test_a_bearer_token_needs_no_csrf_header(ctx):
    async with ctx.client() as c:
        token = (await _login(c)).json()["access_token"]
    async with ctx.client() as api:                                  # no cookie jar
        h = {"Authorization": f"Bearer {token}"}
        assert (await api.post("/api/probe", headers=h)).status_code == 200


async def test_no_session_means_401_and_a_foreign_token_in_the_cookie_is_refused(ctx):
    from app.core.tokens import encode
    async with ctx.client() as c:
        assert (await c.get("/api/probe")).status_code == 401
        other = encode({"iss": "https://elsewhere.example", "sub": "x"}, "k" * 40, algorithm="HS256")
        c.cookies.set(SESSION_COOKIE, other)
        assert (await c.get("/api/probe")).status_code == 401


async def test_the_cookie_is_ignored_outside_local_mode(ctx, monkeypatch):
    async with ctx.client() as c:
        await _login(c)
        monkeypatch.setattr(ctx.settings, "auth_mode", "oidc")
        assert (await c.get("/api/probe")).status_code == 401


async def test_forced_password_change_is_enforced_by_the_api(ctx):
    await ctx.set_flag(True)
    async with ctx.client() as c:
        assert (await _login(c)).json()["must_change_password"] is True
        for call in (c.get("/api/probe"), c.post("/api/probe", headers=CSRF)):
            r = await call
            assert r.status_code == 403 and "Password change required" in r.json()["detail"]
        assert (await c.get("/api/auth/me")).json()["user"]["must_change_password"] is True
        r = await c.post("/api/auth/change-password", headers=CSRF,
                         json={"current_password": FIRST, "new_password": SECOND})
        assert r.status_code == 200
        assert (await c.get("/api/probe")).status_code == 200        # same browser carries on


async def test_changing_the_password_ends_older_sessions(ctx):
    async with ctx.client() as c, ctx.client() as other:
        old = (await _login(c)).json()["access_token"]
        await _login(other)                                          # a second device
        r = await c.post("/api/auth/change-password", headers=CSRF,
                         json={"current_password": FIRST, "new_password": SECOND})
        new = r.json()["access_token"]
        assert new != old and SESSION_COOKIE in r.headers["set-cookie"]
        assert (await other.get("/api/probe")).status_code == 401
        async with ctx.client() as api:
            assert (await api.get("/api/probe", headers={"Authorization": f"Bearer {old}"})).status_code == 401
            assert (await api.get("/api/probe", headers={"Authorization": f"Bearer {new}"})).status_code == 200
        assert (await _login(c, FIRST)).status_code == 401
        assert (await _login(c, SECOND)).status_code == 200


async def test_new_password_must_be_new_and_meet_the_policy(ctx):
    async with ctx.client() as c:
        await _login(c)
        for new, why in ((FIRST, "must differ"), ("short", "at least 10"), ("x" * 1025, None)):
            r = await c.post("/api/auth/change-password", headers=CSRF,
                             json={"current_password": FIRST, "new_password": new})
            assert r.status_code in (400, 422)
            if why:
                assert why in r.json()["detail"]
        r = await c.post("/api/auth/change-password", headers=CSRF,
                         json={"current_password": "not-it-at-all", "new_password": SECOND})
        assert r.status_code == 400


async def test_logout_drops_the_cookie(ctx):
    async with ctx.client() as c:
        await _login(c)
        r = await c.post("/api/auth/logout", headers=CSRF)
        assert r.status_code == 200 and "max-age=0" in r.headers["set-cookie"].lower()
        assert (await c.get("/api/probe")).status_code == 401


async def test_sign_in_is_refused_under_a_weak_key(ctx, monkeypatch):
    monkeypatch.setattr(ctx.settings, "secret_key", "")
    async with ctx.client() as c:
        r = await _login(c)
        assert r.status_code == 503 and "BULWARK_SECRET_KEY" in r.json()["detail"]
        assert "set-cookie" not in r.headers


def test_password_version_changes_with_the_hash_and_hides_it():
    a, b = hash_password("first-password"), hash_password("first-password")
    assert local_auth.password_version(a) != local_auth.password_version(b)   # salted
    assert len(local_auth.password_version(a)) == 16 and local_auth.password_version(a) not in a


# ── the password-guessing limit must not depend on Redis ─────────

def test_login_requests_get_their_own_bucket():
    from types import SimpleNamespace as NS
    req = lambda m, p: NS(method=m, url=NS(path=p))
    b = security_middleware._bucket_for
    assert b(req("POST", "/api/auth/login")) == "login"
    assert b(req("POST", "/api/auth/change-password")) == "login"
    assert b(req("GET", "/api/auth/me")) == "auth"
    assert security_middleware.RATE_LIMITS["login"][0] < security_middleware.RATE_LIMITS["auth"][0]


def test_in_process_window_limits_and_recovers():
    allow = security_middleware._local_allow
    security_middleware._local_hits.clear()
    assert all(allow("k", 3, 60, now=100.0 + i) for i in range(3))
    assert allow("k", 3, 60, now=104.0) is False
    assert allow("other", 3, 60, now=104.0) is True          # per address
    assert allow("k", 3, 60, now=161.5) is True              # the window slides


async def test_login_is_limited_when_redis_is_unreachable(monkeypatch):
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    async def ok(request):
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/api/auth/login", ok, methods=["POST"]),
                            Route("/api/other", ok, methods=["POST"])])
    app.add_middleware(security_middleware.RateLimitMiddleware)

    async def no_redis(self):
        return None
    monkeypatch.setattr(security_middleware.RateLimitMiddleware, "_get_redis", no_redis)
    security_middleware._local_hits.clear()
    limit = security_middleware.RATE_LIMITS["login"][0]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        codes = [(await c.post("/api/auth/login")).status_code for _ in range(limit + 2)]
        assert codes == [200] * limit + [429, 429]
        # Other buckets still fail open, so a Redis outage cannot take the API down.
        assert [(await c.post("/api/other")).status_code for _ in range(80)] == [200] * 80

"""BULWARK_-prefixed settings, the legacy fallback and its one-time warning."""
import logging

import pytest

import app
from app import config
from app.config import RENAMED_ENV_NAMES, Settings, legacy_env_names_in_use


@pytest.fixture
def clean_env(monkeypatch):
    import os
    for name in list(os.environ):
        if name.upper() in RENAMED_ENV_NAMES or name.upper().startswith("BULWARK_"):
            monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_prefixed_name_is_read(clean_env):
    clean_env.setenv("BULWARK_SECRET_KEY", "prefixed")
    clean_env.setenv("BULWARK_SMTP_PORT", "2525")
    s = Settings(_env_file=None)
    assert s.secret_key == "prefixed" and s.smtp_port == 2525


def test_legacy_name_still_works_and_prefixed_wins(clean_env):
    clean_env.setenv("SECRET_KEY", "legacy")
    clean_env.setenv("REDIS_URL", "redis://legacy")
    clean_env.setenv("BULWARK_REDIS_URL", "redis://prefixed")
    s = Settings(_env_file=None)
    assert s.secret_key == "legacy"
    assert s.redis_url == "redis://prefixed"


def test_env_file_supports_both_spellings(clean_env, tmp_path):
    env = tmp_path / ".env"
    env.write_text("BULWARK_DATABASE_URL=postgresql+asyncpg://new\nDEMO_MODE=true\n"
                   "ANTHROPIC_API_KEY=k\nCLERK_SECRET_KEY=c\n", encoding="utf-8")
    s = Settings(_env_file=str(env))
    assert s.database_url == "postgresql+asyncpg://new" and s.demo_mode is True
    assert s.anthropic_api_key == "k" and s.clerk_secret_key == "c"
    assert legacy_env_names_in_use({}, str(env)) == ["DEMO_MODE"]


def test_settings_can_still_be_built_by_field_name(clean_env):
    s = Settings(_env_file=None, secret_key="kw", debug=True, allowed_origins="https://a, https://b,")
    assert s.secret_key == "kw" and s.debug is True
    assert s.origins_list == ["https://a", "https://b"]


def test_third_party_names_are_not_renamed():
    for name in ("ANTHROPIC_API_KEY", "CLERK_SECRET_KEY", "CLERK_PUBLISHABLE_KEY",
                 "CLERK_WEBHOOK_SECRET"):
        assert name not in RENAMED_ENV_NAMES
    for name in ("SECRET_KEY", "DATABASE_URL", "REDIS_URL", "SMTP_PASSWORD", "OIDC_ISSUER",
                 "CREDENTIAL_ENCRYPTION_KEY", "ALLOWED_ORIGINS"):
        assert name in RENAMED_ENV_NAMES


def test_legacy_names_listed_only_without_their_prefixed_twin():
    env = {"SECRET_KEY": "a", "smtp_host": "b", "REDIS_URL": "c", "BULWARK_REDIS_URL": "d",
           "TRUSTED_PROXY_COUNT": "1", "PATH": "x", "ANTHROPIC_API_KEY": "k"}
    assert legacy_env_names_in_use(env, None) == ["SECRET_KEY", "SMTP_HOST", "TRUSTED_PROXY_COUNT"]


def test_one_warning_per_process_with_names_and_never_values(monkeypatch, caplog):
    monkeypatch.setattr(config, "_legacy_warning_done", False)
    env = {"SECRET_KEY": "VALUE-THAT-MUST-NOT-BE-LOGGED", "SMTP_PASSWORD": "ALSO-SECRET"}
    with caplog.at_level(logging.WARNING, logger="bulwark.config"):
        config.warn_legacy_env_names(env, None)
        config.warn_legacy_env_names(env, None)
        config.warn_legacy_env_names(env, None)
    assert len(caplog.records) == 1
    text = caplog.text
    assert "SECRET_KEY -> BULWARK_SECRET_KEY" in text and "BULWARK_SMTP_PASSWORD" in text
    assert "VALUE-THAT-MUST-NOT-BE-LOGGED" not in text and "ALSO-SECRET" not in text


def test_no_warning_when_nothing_is_deprecated(monkeypatch, caplog):
    monkeypatch.setattr(config, "_legacy_warning_done", False)
    with caplog.at_level(logging.WARNING, logger="bulwark.config"):
        config.warn_legacy_env_names({"BULWARK_SECRET_KEY": "x"}, None)
    assert caplog.records == []


def test_defaults_match_the_suite_ports_and_release(clean_env):
    s = Settings(_env_file=None)
    assert s.origins_list == ["http://localhost:3001"]       # the UI's published port
    assert s.app_version == app.__version__


def test_trusted_proxy_count_reads_prefixed_then_legacy(monkeypatch):
    from app.core.security_middleware import _client_ip
    from .conftest import ns
    request = ns(headers={"x-forwarded-for": "9.9.9.9, 1.2.3.4"}, client=ns(host="10.0.0.1"))
    monkeypatch.delenv("BULWARK_TRUSTED_PROXY_COUNT", raising=False)
    monkeypatch.delenv("TRUSTED_PROXY_COUNT", raising=False)
    assert _client_ip(request) == "10.0.0.1"                 # header ignored by default
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "1")
    assert _client_ip(request) == "1.2.3.4"
    monkeypatch.setenv("BULWARK_TRUSTED_PROXY_COUNT", "2")
    assert _client_ip(request) == "9.9.9.9"


async def test_api_responses_are_not_cacheable_and_carry_security_headers():
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse
    from httpx import ASGITransport, AsyncClient
    from app.core.security_middleware import SecurityHeadersMiddleware

    api = FastAPI()
    api.add_middleware(SecurityHeadersMiddleware)

    @api.get("/api/x")
    async def x():
        return {"ok": True}

    @api.get("/api/own")
    async def own():
        return JSONResponse({"ok": True}, headers={"Cache-Control": "private, max-age=5"})

    @api.get("/health")
    async def health():
        return {"ok": True}

    async with AsyncClient(transport=ASGITransport(app=api), base_url="http://test") as http:
        r = await http.get("/api/x")
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert "default-src 'none'" in r.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert r.headers["referrer-policy"] and r.headers["permissions-policy"]
        assert (await http.get("/api/own")).headers["cache-control"] == "private, max-age=5"
        assert "cache-control" not in (await http.get("/health")).headers

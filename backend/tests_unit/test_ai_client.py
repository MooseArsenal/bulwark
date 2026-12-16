"""The API client: off by default, no tools, strict schema, graceful failure.

These tests drive the real Anthropic SDK against a mock HTTP transport, so the
assertions are about the request the SDK would actually have sent.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import BaseModel

from app.services.ai import schemas
from app.services.ai.client import (
    AINotConfigured, AIUnavailable, ai_configured, call_structured,
)
from tests_unit.conftest import make_settings

BACKEND = Path(__file__).resolve().parents[1]

TRIAGE = {"groups": [{
    "finding_refs": ["F1"], "root_cause": "rc", "impact_note": "impact",
    "verdict": "needs_review", "verdict_reason": "why", "confidence": "low",
}]}


async def _call(api, settings, **kw):
    return await call_structured(
        feature="triage", system="SYSTEM", user_content="USER",
        output_model=schemas.TriageOutput, settings=settings, client=api.client(), **kw,
    )


# ── Off by default ───────────────────────────────────────────────

def test_defaults_are_off():
    from app.config import Settings
    fields = Settings.model_fields
    assert fields["bulwark_ai_enabled"].default is False
    assert fields["anthropic_api_key"].default == ""
    assert fields["bulwark_llm_model"].default == "claude-opus-5-5"


@pytest.mark.parametrize("overrides", [
    {"bulwark_ai_enabled": False, "anthropic_api_key": ""},
    {"bulwark_ai_enabled": False},                    # key present, not enabled
    {"anthropic_api_key": ""},                        # enabled, no key
    {"anthropic_api_key": "   "},
])
async def test_no_request_unless_key_and_flag(api, overrides):
    settings = make_settings(**overrides)
    assert not ai_configured(settings)
    with pytest.raises(AINotConfigured) as exc:
        await _call(api, settings)
    assert "not configured" in exc.value.public_message
    assert api.requests == []          # nothing left the process


async def test_missing_sdk_is_not_configured_not_a_crash(api, settings, monkeypatch):
    monkeypatch.setitem(sys.modules, "anthropic", None)   # import -> ImportError
    with pytest.raises(AINotConfigured) as exc:
        await call_structured(
            feature="triage", system="s", user_content="u",
            output_model=schemas.TriageOutput, settings=settings, client=object(),
        )
    assert exc.value.reason == "sdk_not_installed"


def test_importing_the_feature_does_not_import_the_sdk():
    """The app must start, and scan, without `anthropic` being loaded."""
    code = (
        "import sys\n"
        "import app.services.ai.features, app.services.ai.client, app.services.ai.markdown\n"
        "import app.routers.ai, app.cli\n"
        "assert 'anthropic' not in sys.modules, 'anthropic imported eagerly'\n"
        "print('ok')\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], cwd=BACKEND, capture_output=True, text=True,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "ok"


# ── Request shape ────────────────────────────────────────────────

async def test_request_has_no_tools_and_a_strict_schema(api, settings):
    api.respond(TRIAGE)
    parsed, usage = await _call(api, settings)
    body = api.last

    assert body["model"] == "claude-opus-5-5"
    assert body["thinking"] == {"type": "adaptive"}
    # The model is given nothing to act with.
    assert "tools" not in body and "tool_choice" not in body
    # No sampling knobs, no thinking budget, no assistant prefill.
    assert "temperature" not in body and "top_p" not in body
    assert "budget_tokens" not in json.dumps(body)
    assert [m["role"] for m in body["messages"]] == ["user"]
    assert api.last_system_text == "SYSTEM"
    assert api.last_user_text == "USER"

    fmt = body["output_config"]["format"]
    assert fmt["type"] == "json_schema"
    schema = json.dumps(fmt["schema"])
    for verdict in ("likely_true_positive", "likely_false_positive", "needs_review"):
        assert verdict in schema
    assert '"additionalProperties": false' in schema
    # No channel for restating a severity.
    assert "severity" not in schema

    assert isinstance(parsed, schemas.TriageOutput)
    assert (usage.input_tokens, usage.output_tokens, usage.model) == (123, 45, "claude-opus-5-5")


def test_model_comes_from_env(monkeypatch):
    from app.config import Settings
    monkeypatch.setenv("BULWARK_LLM_MODEL", "claude-sonnet-5-5")
    monkeypatch.setenv("BULWARK_AI_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setenv("BULWARK_AI_DAILY_QUOTA", "7")
    s = Settings(_env_file=None)
    assert s.bulwark_llm_model == "claude-sonnet-5-5"
    assert s.ai_assist_available and s.bulwark_ai_daily_quota == 7


def test_client_has_a_timeout_and_bounded_retries(settings):
    from app.services.ai.client import _build_client
    client = _build_client(make_settings(bulwark_ai_timeout_seconds=12.5))
    assert client.timeout == 12.5
    assert client.max_retries == 1


# ── Failure handling ─────────────────────────────────────────────

async def test_refusal_is_checked_before_content(api, settings):
    api.respond("", stop_reason="refusal")
    with pytest.raises(AIUnavailable) as exc:
        await _call(api, settings)
    assert exc.value.reason == "refusal"
    assert exc.value.usage.input_tokens == 123      # still accounted for


async def test_max_tokens_is_not_parsed(api, settings):
    api.respond('{"groups": [{"finding_refs": ["F1"], "root_ca', stop_reason="max_tokens")
    with pytest.raises(AIUnavailable) as exc:
        await _call(api, settings)
    assert exc.value.reason == "truncated"


@pytest.mark.parametrize("status, reason", [
    (400, "bad_request"), (401, "auth"), (403, "permission"), (404, "model_not_found"),
    (429, "rate_limited"), (500, "api_status"), (529, "api_status"),
])
async def test_api_errors_degrade_to_unavailable(api, settings, status, reason):
    api.respond(
        {"type": "error", "error": {"type": "x", "message": "boom"}}, status=status
    )
    with pytest.raises(AIUnavailable) as exc:
        await _call(api, settings)
    assert exc.value.reason == reason
    assert "unavailable" in exc.value.public_message.lower()
    assert "boom" not in exc.value.public_message


async def test_timeout_degrades_to_unavailable(api, settings):
    import httpx2
    api.raise_exc = httpx2.ReadTimeout("slow")
    with pytest.raises(AIUnavailable) as exc:
        await _call(api, settings)
    assert exc.value.reason == "timeout"


async def test_connection_error_degrades_to_unavailable(api, settings):
    import httpx2
    api.raise_exc = httpx2.ConnectError("no route")
    with pytest.raises(AIUnavailable) as exc:
        await _call(api, settings)
    assert exc.value.reason == "connection"


@pytest.mark.parametrize("payload", [
    {"groups": [{"finding_refs": ["F1"], "root_cause": "x", "impact_note": "y",
                 "verdict": "definitely_fine", "verdict_reason": "z", "confidence": "low"}]},
    {"groups": [{"finding_refs": ["F1"], "root_cause": "x", "impact_note": "y",
                 "verdict": "needs_review", "verdict_reason": "z", "confidence": "certain"}]},
    {"groups": "none"},
    {"groups": [], "severity_overrides": {"F1": "INFO"}},
    "this is not json",
])
async def test_output_outside_the_schema_is_rejected(api, settings, payload):
    """Even if the API returned off-schema text, it never becomes a result."""
    api.respond(payload)
    with pytest.raises(AIUnavailable) as exc:
        await _call(api, settings)
    assert exc.value.reason == "invalid_output"

"""
Fixtures for the database-free unit tests.

Unlike tests/ (which needs the Postgres from docker-compose), everything here
runs with no external service:

  * the Anthropic API is replaced at the HTTP layer with a mock transport, so
    the real SDK still builds the request — which lets tests assert on the
    exact JSON that would have left the server;
  * the API tests use an in-memory SQLite database with the real models;
  * Redis is a small in-memory fake.

Run:  pytest tests_unit
"""
import json
from types import SimpleNamespace

import pytest

from app.config import Settings, get_settings

MODEL = "claude-opus-5-5"
# Not a real key: the SDK is pointed at a mock transport in every test.
FAKE_KEY = "test-key-" + "not-real"


def make_settings(**overrides) -> Settings:
    """Settings with AI assist ON, independent of the developer's environment."""
    base = dict(
        anthropic_api_key=FAKE_KEY,
        bulwark_ai_enabled=True,
        bulwark_llm_model=MODEL,
        bulwark_ai_daily_quota=50,
        bulwark_ai_timeout_seconds=5.0,
        bulwark_ai_max_findings=60,
        bulwark_ai_max_evidence_bytes=1500,
    )
    base.update(overrides)
    return Settings(_env_file=None, **base)


def message_json(payload, *, stop_reason="end_turn", input_tokens=123, output_tokens=45):
    """A Messages API response body whose text block is `payload` as JSON."""
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": MODEL,
        "content": [{"type": "text", "text": text}] if text else [],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
    }


class FakeAPI:
    """Stands in for api.anthropic.com. Records every request body."""

    def __init__(self):
        self.requests: list[dict] = []
        self.raw_bodies: list[str] = []
        self.status = 200
        self.body = message_json({})
        self.raise_exc = None

    def respond(self, payload=None, *, status=200, **kw):
        self.status = status
        self.body = payload if status != 200 else message_json(payload, **kw)

    def handler(self, request):
        import httpx2
        raw = request.content.decode("utf-8")
        self.raw_bodies.append(raw)
        self.requests.append(json.loads(raw))
        if self.raise_exc is not None:
            raise self.raise_exc
        return httpx2.Response(
            self.status, json=self.body, headers={"request-id": "req_test"}
        )

    def client(self, settings=None):
        import anthropic
        import httpx2
        return anthropic.AsyncAnthropic(
            api_key=FAKE_KEY,
            max_retries=0,
            timeout=5.0,
            http_client=anthropic.DefaultAsyncHttpxClient(
                transport=httpx2.MockTransport(self.handler)
            ),
        )

    @property
    def last(self) -> dict:
        return self.requests[-1]

    @property
    def last_raw(self) -> str:
        return self.raw_bodies[-1]

    @property
    def last_user_text(self) -> str:
        content = self.last["messages"][0]["content"]
        if isinstance(content, str):
            return content
        return "".join(b.get("text", "") for b in content)

    @property
    def last_system_text(self) -> str:
        system = self.last["system"]
        if isinstance(system, str):
            return system
        return "".join(b.get("text", "") for b in system)


@pytest.fixture
def api():
    return FakeAPI()


@pytest.fixture
def settings():
    return make_settings()


@pytest.fixture
def ai_on(monkeypatch, api):
    """Switch AI assist on process-wide and route the SDK to the fake API."""
    live = get_settings()
    for name, value in make_settings().model_dump().items():
        if name.startswith(("bulwark_", "anthropic_")):
            monkeypatch.setattr(live, name, value)
    from app.services.ai import client as ai_client
    monkeypatch.setattr(ai_client, "_build_client", api.client)
    return api


@pytest.fixture
def ai_off(monkeypatch, api):
    """The default state, pinned regardless of the developer's environment.

    The SDK is still routed to the fake so a test can prove no request left.
    """
    live = get_settings()
    monkeypatch.setattr(live, "bulwark_ai_enabled", False)
    monkeypatch.setattr(live, "anthropic_api_key", "")
    from app.services.ai import client as ai_client
    monkeypatch.setattr(ai_client, "_build_client", api.client)
    return api


class FakeRedis:
    def __init__(self):
        self.store: dict[str, int] = {}
        self.ttl: dict[str, int] = {}
        self.fail = False

    def _check(self):
        if self.fail:
            raise ConnectionError("redis down")

    async def incr(self, key):
        self._check()
        self.store[key] = self.store.get(key, 0) + 1
        return self.store[key]

    async def decr(self, key):
        self._check()
        self.store[key] = self.store.get(key, 0) - 1
        return self.store[key]

    async def expire(self, key, seconds):
        self._check()
        self.ttl[key] = seconds
        return True

    async def get(self, key):
        self._check()
        value = self.store.get(key)
        return None if value is None else str(value).encode()


@pytest.fixture
def fake_redis():
    return FakeRedis()


def finding(**overrides) -> dict:
    base = {
        "id": "id-1",
        "title": "Missing security header: Content-Security-Policy",
        "severity": "MEDIUM",
        "source": "header_scanner",
        "cve_id": None,
        "cwe_id": "CWE-693",
        "owasp_category": "A05",
        "description": "The response does not set a Content-Security-Policy header.",
        "evidence": "GET / HTTP/1.1\nServer: nginx/1.18.0",
        "remediation": "Set a Content-Security-Policy header.",
    }
    base.update(overrides)
    return base


def ns(**kw):
    return SimpleNamespace(**kw)


# ── Siege Tower engine (optional dependency) ─────────────────────

@pytest.fixture
def siege_engine():
    """The real engine, from the installed package or BULWARK_SIEGETOWER_PATH.

    Tests that need it skip cleanly when it is not available.
    """
    from app.services import siege_adapter
    if not siege_adapter.engine_available() and not siege_adapter.reload_engine():
        pytest.skip("siege_tower engine not installed (set BULWARK_SIEGETOWER_PATH)")
    return siege_adapter


@pytest.fixture
def no_siege_engine(monkeypatch):
    """The state of a deployment without the optional engine."""
    from app.services import siege_adapter
    monkeypatch.setattr(siege_adapter, "_ENGINE", None)
    monkeypatch.setattr(siege_adapter, "ENGINE_AVAILABLE", False)
    monkeypatch.setattr(siege_adapter, "ENGINE_VERSION", None)
    return siege_adapter

"""
The single place Bulwark talks to the Anthropic API.

Every feature goes through call_structured(), which means every call shares
the same guarantees: gated on configuration, no tools, a strict output schema,
a bounded timeout, and failures mapped to one exception type that callers turn
into "AI assist unavailable" without touching the scan path.

The `anthropic` package is imported inside the function, not at module import,
so a deployment that never enables AI assist does not need it installed.
"""
from dataclasses import asdict, dataclass

import structlog
from pydantic import BaseModel, ValidationError

from app.config import get_settings

logger = structlog.get_logger()

NOT_CONFIGURED_MESSAGE = (
    "AI assist is not configured on this server. It is off by default: set "
    "ANTHROPIC_API_KEY and BULWARK_AI_ENABLED=true to enable it."
)
UNAVAILABLE_MESSAGE = "AI assist is temporarily unavailable. Scan results are unaffected."


@dataclass
class AIUsage:
    """Token accounting for one call. Counts only — never content."""
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0
    request_id: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


class AIAssistError(Exception):
    """Base for every AI assist failure. `reason` is a short machine code."""

    def __init__(self, reason: str, public_message: str, usage: AIUsage | None = None):
        super().__init__(f"{reason}: {public_message}")
        self.reason = reason
        self.public_message = public_message
        self.usage = usage or AIUsage()


class AINotConfigured(AIAssistError):
    def __init__(self, reason: str = "not_configured"):
        super().__init__(reason, NOT_CONFIGURED_MESSAGE)


class AIUnavailable(AIAssistError):
    def __init__(self, reason: str, usage: AIUsage | None = None):
        super().__init__(reason, UNAVAILABLE_MESSAGE, usage)


def ai_configured(settings=None) -> bool:
    """True only when the operator has both enabled AI assist and set a key."""
    settings = settings or get_settings()
    return bool(settings.ai_assist_available)


def _usage_from(response, model: str) -> AIUsage:
    usage = getattr(response, "usage", None)

    def _n(name: str) -> int:
        value = getattr(usage, name, 0) if usage is not None else 0
        return int(value) if isinstance(value, (int, float)) else 0

    request_id = getattr(response, "_request_id", None)
    return AIUsage(
        model=str(getattr(response, "model", None) or model),
        input_tokens=_n("input_tokens"),
        output_tokens=_n("output_tokens"),
        cache_read_input_tokens=_n("cache_read_input_tokens"),
        cache_creation_input_tokens=_n("cache_creation_input_tokens"),
        request_id=request_id if isinstance(request_id, str) else None,
    )


def _build_client(settings):
    """Create the async client. Separate so tests can substitute a fake."""
    import anthropic  # lazy: optional dependency

    return anthropic.AsyncAnthropic(
        api_key=settings.anthropic_api_key,
        timeout=float(settings.bulwark_ai_timeout_seconds),
        # One retry at most: the SDK's default of two would triple the time a
        # caller can be left waiting behind an already generous timeout.
        max_retries=1,
    )


async def call_structured(
    *,
    feature: str,
    system: str,
    user_content: str,
    output_model: type[BaseModel],
    max_tokens: int = 8000,
    settings=None,
    client=None,
) -> tuple[BaseModel, AIUsage]:
    """Make one schema-constrained, tool-less call and return the parsed output.

    Raises AINotConfigured when AI assist is off, AIUnavailable for anything
    that goes wrong talking to the API or reading its answer. Never returns
    partially-validated output.
    """
    settings = settings or get_settings()
    if not ai_configured(settings):
        raise AINotConfigured()

    try:
        import anthropic
    except ImportError:
        logger.warning("ai.sdk_missing", feature=feature)
        raise AINotConfigured("sdk_not_installed")

    model = settings.bulwark_llm_model
    if client is None:
        client = _build_client(settings)

    try:
        # The SDK derives the strict JSON schema from the Pydantic model.
        schema = anthropic.transform_schema(output_model)
        # No `tools` and no `tool_choice`: the model can only return text that
        # fits the schema. It has nothing to act with, whatever a scanned page
        # tells it to do.
        #
        # messages.create + output_config.format rather than messages.parse:
        # parse() validates the body eagerly, so a response cut off at
        # max_tokens would surface as a parse error before stop_reason could
        # be examined. Here nothing is read until stop_reason has been checked.
        response = await client.messages.create(
            model=model,
            max_tokens=max_tokens,
            thinking={"type": "adaptive"},
            system=system,
            messages=[{"role": "user", "content": user_content}],
            output_config={"format": {"type": "json_schema", "schema": schema}},
        )
    except anthropic.APITimeoutError:
        logger.warning("ai.call_failed", feature=feature, reason="timeout")
        raise AIUnavailable("timeout")
    except anthropic.AuthenticationError:
        logger.error("ai.call_failed", feature=feature, reason="auth")
        raise AIUnavailable("auth")
    except anthropic.PermissionDeniedError:
        logger.error("ai.call_failed", feature=feature, reason="permission")
        raise AIUnavailable("permission")
    except anthropic.NotFoundError:
        # Almost always a wrong BULWARK_LLM_MODEL.
        logger.error("ai.call_failed", feature=feature, reason="model_not_found", model=model)
        raise AIUnavailable("model_not_found")
    except anthropic.BadRequestError as exc:
        # Status and request id only — the message can echo request content.
        logger.error(
            "ai.call_failed", feature=feature, reason="bad_request",
            request_id=getattr(exc, "request_id", None),
        )
        raise AIUnavailable("bad_request")
    except anthropic.RateLimitError:
        logger.warning("ai.call_failed", feature=feature, reason="rate_limited")
        raise AIUnavailable("rate_limited")
    except anthropic.APIStatusError as exc:
        logger.warning(
            "ai.call_failed", feature=feature, reason="api_status",
            status=getattr(exc, "status_code", None),
            request_id=getattr(exc, "request_id", None),
        )
        raise AIUnavailable("api_status")
    except anthropic.APIConnectionError:
        logger.warning("ai.call_failed", feature=feature, reason="connection")
        raise AIUnavailable("connection")
    except anthropic.AnthropicError as exc:
        logger.warning(
            "ai.call_failed", feature=feature, reason="sdk_error",
            error_type=type(exc).__name__,
        )
        raise AIUnavailable("sdk_error")
    except Exception as exc:
        # Last resort, so no failure in this path can surface as a 500 or
        # reach a caller as anything other than "unavailable".
        logger.warning(
            "ai.call_failed", feature=feature, reason="unexpected",
            error_type=type(exc).__name__,
        )
        raise AIUnavailable("unexpected")

    usage = _usage_from(response, model)

    # stop_reason is checked BEFORE any content is read: a refusal carries no
    # usable output, and a max_tokens stop means the JSON was cut off.
    stop_reason = getattr(response, "stop_reason", None)
    if stop_reason == "refusal":
        logger.warning("ai.call_failed", feature=feature, reason="refusal")
        raise AIUnavailable("refusal", usage)
    if stop_reason == "max_tokens":
        logger.warning("ai.call_failed", feature=feature, reason="truncated")
        raise AIUnavailable("truncated", usage)

    # output_config.format makes the first text block the JSON document.
    text = next(
        (b.text for b in (response.content or []) if getattr(b, "type", None) == "text"),
        None,
    )
    if not text:
        logger.warning("ai.call_failed", feature=feature, reason="no_output")
        raise AIUnavailable("no_output", usage)

    # Validated again here, against the same model: constrained decoding is
    # the first line, not the only one. Anything off-schema is discarded whole.
    try:
        parsed = output_model.model_validate_json(text)
    except ValidationError:
        logger.warning("ai.call_failed", feature=feature, reason="invalid_output")
        raise AIUnavailable("invalid_output", usage)

    return parsed, usage

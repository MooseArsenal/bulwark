"""
Siege Tower adapter — the bridge between Bulwark and the Siege Tower engine.

Siege Tower's planning engine is the dependency-free Python package
``siege_tower`` from https://github.com/MooseArsenal/SiegeTower. It turns a
structured Rules of Engagement into ranked, ATT&CK-mapped attack plans. This
module maps a validated request onto the engine's ``EngagementInput``, calls
``build_plans`` and returns plain JSON-safe dicts. It is STATELESS: nothing is
stored, and there is no database access here.

SAFETY INVARIANTS
  * The engine never executes anything and has no network access. Neither does
    this adapter: it starts no process, opens no socket, and contacts no
    target. Its only inputs are the rules of engagement a user typed in and
    (optionally) findings Bulwark has already stored; its only output is plan
    text.
  * There is deliberately no code path, here or in the router, that runs a
    tool named in a plan. Do not add one.

The engine is an OPTIONAL dependency (backend/requirements-siege.txt). The
import is defensive: when the package is absent ``ENGINE_AVAILABLE`` is False
and the API answers 503 instead of the whole application failing to start.

Locating the engine: a normal ``import siege_tower`` (the pip-installed
package), or, when ``BULWARK_SIEGETOWER_PATH`` is set, that one directory —
which must exist and contain the ``siege_tower`` package. No other location is
searched.
"""
from __future__ import annotations

import dataclasses
import enum
import importlib
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import structlog
from pydantic import BaseModel, ConfigDict, Field

logger = structlog.get_logger()

PATH_ENV = "BULWARK_SIEGETOWER_PATH"
NOT_INSTALLED_MESSAGE = (
    "The Siege Tower planning engine is not installed. Install the optional "
    "dependency (pip install -r requirements-siege.txt) or set "
    f"{PATH_ENV} to a directory containing the siege_tower package."
)

# ── Bounds on a request (also published by reference_catalog) ────
MAX_LIST_ITEMS = 32
MAX_FORBIDDEN_TECHNIQUES = 200
MAX_TOKEN_CHARS = 64
MAX_NOTE_CHARS = 2000
MAX_TIME_BUDGET_HOURS = 10_000.0
MIN_PLANS, MAX_PLANS = 3, 5
MAX_CONTEXT_FINDINGS = 25

_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_ADVERSARY = re.compile(r"^[A-Za-z0-9 ._\-]{1,64}$")


class EngineUnavailable(RuntimeError):
    """A plan was requested but the engine package is not present."""


class InvalidEngagement(ValueError):
    """The request cannot be mapped to a valid engine input."""


# ── Defensive engine import ──────────────────────────────────────

def _path_from_env(environ=None) -> Path | None:
    """The explicit engine directory, or None. Raises if set but unusable."""
    environ = os.environ if environ is None else environ
    raw = (environ.get(PATH_ENV) or "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_dir():
        raise EngineUnavailable(f"{PATH_ENV} is not an existing directory")
    if not (path / "siege_tower" / "__init__.py").is_file():
        raise EngineUnavailable(f"{PATH_ENV} does not contain the siege_tower package")
    return path.resolve()


def load_engine(environ=None) -> SimpleNamespace | None:
    """Import the engine and return the names the adapter uses, or None."""
    try:
        explicit = _path_from_env(environ)
        if explicit is not None and str(explicit) not in sys.path:
            # Appended, never inserted first: the directory may hold other
            # top-level packages and must not shadow anything installed.
            sys.path.append(str(explicit))
        st = importlib.import_module("siege_tower")
        schema = importlib.import_module("siege_tower.schema")
        capabilities = importlib.import_module("siege_tower.capabilities")
        return SimpleNamespace(
            version=str(getattr(st, "__version__", "unknown")),
            build_plans=st.build_plans,
            EngagementInput=schema.EngagementInput,
            Objective=schema.Objective,
            BoxType=schema.BoxType,
            Platform=schema.Platform,
            Restriction=schema.Restriction,
            Tactic=schema.Tactic,
            capability_labels=dict(capabilities.CAPABILITY_LABELS),
            playbook_meta=getattr(st, "playbook_meta", lambda: {}),
        )
    except Exception as exc:
        # Type only: an import error message can carry filesystem paths.
        logger.info("siege.engine_unavailable", error_type=type(exc).__name__)
        return None


_ENGINE: SimpleNamespace | None = load_engine()
ENGINE_AVAILABLE: bool = _ENGINE is not None
ENGINE_VERSION: str | None = _ENGINE.version if _ENGINE else None


def reload_engine(environ=None) -> bool:
    """Re-run the import (used by tests and after changing the path)."""
    global _ENGINE, ENGINE_AVAILABLE, ENGINE_VERSION
    _ENGINE = load_engine(environ)
    ENGINE_AVAILABLE = _ENGINE is not None
    ENGINE_VERSION = _ENGINE.version if _ENGINE else None
    return ENGINE_AVAILABLE


def engine_available() -> bool:
    return _ENGINE is not None


def _engine() -> SimpleNamespace:
    if _ENGINE is None:
        raise EngineUnavailable(NOT_INSTALLED_MESSAGE)
    return _ENGINE


# ── Request model: the rules of engagement ───────────────────────

_Token = Field(min_length=1, max_length=MAX_TOKEN_CHARS)


class PlanRequest(BaseModel):
    """A structured Rules of Engagement.

    Sizes are bounded here; the VALUES of the enumerated fields are checked by
    ``build_engagement_input`` against the installed engine's own vocabulary,
    so Bulwark never carries a second copy of it that could drift.
    """
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    objective: str = _Token
    box_type: str = Field(default="black", min_length=1, max_length=MAX_TOKEN_CHARS)
    scope_platforms: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    provided_access: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    restrictions: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    forbidden_technique_ids: list[str] = Field(
        default_factory=list, max_length=MAX_FORBIDDEN_TECHNIQUES
    )
    forbidden_tactics: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    time_budget_hours: float | None = Field(default=None, gt=0, le=MAX_TIME_BUDGET_HOURS)
    allow_evidence_removal: bool = False
    emulate_adversary: str | None = Field(default=None, max_length=MAX_TOKEN_CHARS)
    max_plans: int = Field(default=MAX_PLANS, ge=MIN_PLANS, le=MAX_PLANS)
    objective_note: str | None = Field(default=None, max_length=MAX_NOTE_CHARS)


# ── Mapping: request → EngagementInput ───────────────────────────

def _one(enum_cls, value: str, field: str):
    try:
        return enum_cls(value)
    except ValueError:
        allowed = ", ".join(e.value for e in enum_cls)
        raise InvalidEngagement(f"{field}: unknown value {value[:MAX_TOKEN_CHARS]!r}. "
                                f"Allowed: {allowed}") from None


def _many(enum_cls, values: list[str], field: str) -> list:
    out, seen = [], set()
    for value in values:
        if not isinstance(value, str) or not value or len(value) > MAX_TOKEN_CHARS:
            raise InvalidEngagement(f"{field}: every entry must be a short string")
        member = _one(enum_cls, value, field)
        if member not in seen:
            seen.add(member)
            out.append(member)
    return out


def build_engagement_input(req: PlanRequest):
    """Validate a request against the engine's vocabulary and build its input.

    Unknown values are rejected, never silently dropped: a restriction the
    engine did not understand would otherwise be a restriction not applied.
    """
    eng = _engine()

    provided: list[str] = []
    for token in req.provided_access:
        if token not in eng.capability_labels:
            allowed = ", ".join(sorted(eng.capability_labels))
            raise InvalidEngagement(
                f"provided_access: unknown capability {str(token)[:MAX_TOKEN_CHARS]!r}. "
                f"Allowed: {allowed}"
            )
        if token not in provided:
            provided.append(token)

    forbidden_ids: list[str] = []
    for tid in req.forbidden_technique_ids:
        tid = str(tid).strip().upper()
        if not _TECHNIQUE_ID.match(tid):
            raise InvalidEngagement(
                "forbidden_technique_ids: entries must look like T1190 or T1558.003"
            )
        if tid not in forbidden_ids:
            forbidden_ids.append(tid)

    adversary = req.emulate_adversary or None
    if adversary is not None and not _ADVERSARY.match(adversary):
        raise InvalidEngagement(
            "emulate_adversary: letters, digits, space, dot, dash and underscore only"
        )

    return eng.EngagementInput(
        objective=_one(eng.Objective, req.objective, "objective"),
        box_type=_one(eng.BoxType, req.box_type, "box_type"),
        scope_platforms=_many(eng.Platform, req.scope_platforms, "scope_platforms"),
        provided_access=provided,
        restrictions=_many(eng.Restriction, req.restrictions, "restrictions"),
        forbidden_technique_ids=forbidden_ids,
        forbidden_tactics=_many(eng.Tactic, req.forbidden_tactics, "forbidden_tactics"),
        time_budget_hours=req.time_budget_hours,
        allow_evidence_removal=bool(req.allow_evidence_removal),
        emulate_adversary=adversary,
        max_plans=req.max_plans,
        objective_note=req.objective_note or None,
    )


# ── Plan generation + serialisation ──────────────────────────────

def json_safe(value):
    """Reduce engine output to plain JSON types (dict/list/str/number/bool/None)."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: json_safe(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, enum.Enum):
        return json_safe(value.value)
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted((json_safe(v) for v in value), key=str)
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else None
    if value is None or isinstance(value, (str, int, bool)):
        return value
    return str(value)


def serialise_result(result) -> dict:
    """A PlanResult as a JSON-safe dict."""
    return json_safe(result)


def generate_plans(req: PlanRequest) -> dict:
    """Validate, plan and serialise. Pure computation — nothing is executed."""
    eng = _engine()
    inp = build_engagement_input(req)
    result = eng.build_plans(inp)
    return {
        "engine_version": eng.version,
        "playbook": json_safe(eng.playbook_meta()),
        "advisory": "Plans are documentation for an authorised engagement. "
                    "Bulwark does not run any step of a plan.",
        "result": serialise_result(result),
    }


# ── Reference catalogue for the UI / API ─────────────────────────

def _label(value: str) -> str:
    return value.replace("_", " ").replace("-", " ").title()


def reference_catalog() -> dict:
    """The engine's vocabulary: what a request may contain."""
    if _ENGINE is None:
        return {"engine_available": False, "engine_version": None,
                "detail": NOT_INSTALLED_MESSAGE}
    eng = _ENGINE

    def options(enum_cls):
        return [{"value": e.value, "label": _label(e.value)} for e in enum_cls]

    return {
        "engine_available": True,
        "engine_version": eng.version,
        "playbook": json_safe(eng.playbook_meta()),
        "objectives": options(eng.Objective),
        "box_types": options(eng.BoxType),
        "platforms": options(eng.Platform),
        "restrictions": options(eng.Restriction),
        "tactics": options(eng.Tactic),
        "capabilities": [
            {"value": token, "label": label}
            for token, label in sorted(eng.capability_labels.items())
        ],
        "limits": {
            "max_list_items": MAX_LIST_ITEMS,
            "max_forbidden_technique_ids": MAX_FORBIDDEN_TECHNIQUES,
            "max_objective_note_chars": MAX_NOTE_CHARS,
            "max_time_budget_hours": MAX_TIME_BUDGET_HOURS,
            "min_plans": MIN_PLANS,
            "max_plans": MAX_PLANS,
        },
    }


# ── A completed scan as planning context ─────────────────────────
#
# The engine's EngagementInput has no field for scanner findings: it plans
# from the rules of engagement alone. So a scan does not change what the
# engine computes. Instead the scan's findings are summarised NEXT TO the
# plan, and each plan step is annotated with the stored findings that carry
# the same ATT&CK technique. The response says so (`engine_uses_findings`).

_SEVERITY_RANK = {"INFO": 0, "PASS": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
# Which in-scope platform a scanner's findings point at.
_SOURCE_PLATFORM = {
    "header_scanner": "web", "nikto": "web", "nuclei": "web",
    "exposure_scanner": "web", "ssl_scanner": "web",
    "nmap": "network", "dns_scanner": "network", "shodan": "network",
}


def _get(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _text(value, limit: int) -> str | None:
    if value is None:
        return None
    value = getattr(value, "value", value)
    return str(value)[:limit]


def scan_context(scan, findings) -> dict:
    """Summarise a scan's findings for display beside a plan. Pure."""
    by_severity = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    techniques: dict[str, dict] = {}
    platforms: list[str] = []
    rows = []

    for f in findings:
        severity = (_text(_get(f, "severity"), 16) or "INFO").upper()
        if severity in by_severity:
            by_severity[severity] += 1
        source = _text(_get(f, "source"), 64) or "unknown"
        platform = _SOURCE_PLATFORM.get(source)
        if platform and platform not in platforms:
            platforms.append(platform)
        title = _text(_get(f, "title"), 200) or "Finding"
        technique = (_text(_get(f, "mitre_technique_id"), 16) or "").upper()
        row = {
            "id": _text(_get(f, "id"), 64),
            "title": title,
            "severity": severity,
            "source": source,
            "cwe_id": _text(_get(f, "cwe_id"), 32),
            "cve_id": _text(_get(f, "cve_id"), 32),
            "mitre_technique_id": technique or None,
        }
        rows.append(row)
        if _TECHNIQUE_ID.match(technique):
            entry = techniques.setdefault(
                technique, {"technique_id": technique, "finding_count": 0,
                            "highest_severity": "INFO", "findings": []}
            )
            entry["finding_count"] += 1
            if _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK[entry["highest_severity"]]:
                entry["highest_severity"] = severity
            if len(entry["findings"]) < 5:
                entry["findings"].append({"id": row["id"], "title": title, "severity": severity})

    rows.sort(key=lambda r: (-_SEVERITY_RANK.get(r["severity"], 0), r["title"]))
    if _ENGINE is not None:
        known = {p.value for p in _ENGINE.Platform}
        platforms = [p for p in platforms if p in known]

    return {
        "scan_id": _text(_get(scan, "id"), 64),
        "target": _text(_get(scan, "target"), 512),
        "finding_count": len(rows),
        "by_severity": by_severity,
        "techniques": [techniques[k] for k in sorted(techniques)],
        "top_findings": rows[:MAX_CONTEXT_FINDINGS],
        "suggested_scope_platforms": platforms,
    }


def annotate_with_scan(plan: dict, context: dict) -> dict:
    """Attach matching stored findings to each plan step. Returns `plan`.

    A step matches a finding when they share a technique id, or when one is
    the sub-technique of the other (T1552 and T1552.001).
    """
    by_technique = {t["technique_id"]: t for t in context.get("techniques", [])}

    def matches(step_id: str) -> list[dict]:
        found = []
        for tid, entry in by_technique.items():
            if tid == step_id or tid.startswith(step_id + ".") or step_id.startswith(tid + "."):
                found.extend(entry["findings"])
        return found[:5]

    for option in (plan.get("result") or {}).get("options", []):
        supported = 0
        for step in option.get("steps", []):
            evidence = matches(str(step.get("technique_id") or ""))
            step["scan_findings"] = evidence
            if evidence:
                supported += 1
        option["steps_supported_by_scan"] = supported

    plan["scan_context"] = context
    plan["engine_uses_findings"] = False
    plan["scan_note"] = (
        "The Siege Tower engine plans from the rules of engagement only; it has "
        "no input for scanner findings. This scan's findings are summarised in "
        "scan_context, and plan steps list stored findings that share their "
        "ATT&CK technique (scan_findings). The ranking is not changed by them."
    )
    return plan


def generate_plans_for_scan(req: PlanRequest, scan, findings) -> dict:
    """Plan from the RoE, then set the scan's findings beside the plan."""
    return annotate_with_scan(generate_plans(req), scan_context(scan, findings))

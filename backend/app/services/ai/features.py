"""
The four AI assist features.

Each follows the same three steps:

  prepare   reduce the input to the minimum needed, redact it, cap it, and
            replace real finding ids with short per-request refs (F1, F2, ...);
  call      one schema-constrained, tool-less request (client.call_structured);
  validate  treat the answer as untrusted: map refs back to real ids and drop
            any that were not in the request, bound every string, and return a
            plain dict labelled as AI-generated advice.

Nothing in this module touches the database or mutates its inputs. Callers
decide where the returned annotation is stored; findings are never written.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser

from app.config import get_settings
from app.services.ai import AI_DISCLAIMER
from app.services.ai import prompts, schemas
from app.services.ai.client import AIUsage, call_structured
from app.services.ai.redaction import prepare_untrusted, redact_text
from app.services.fingerprint import finding_fingerprint

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "PASS": 0}

# Per-field byte caps for scanner text other than evidence (which is set by
# BULWARK_AI_MAX_EVIDENCE_BYTES).
_TITLE_BYTES = 300
_DESCRIPTION_BYTES = 600
_REMEDIATION_BYTES = 400

# User-supplied free text (also enforced at the API boundary).
MAX_STACK_HINT_CHARS = 200
MAX_AUTH_DESCRIPTION_CHARS = 4000
MAX_LOGIN_FORM_CHARS = 20000

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TRUNCATED = " …[truncated]"


# ── Shared helpers ───────────────────────────────────────────────

def _clip(value, max_chars: int) -> str:
    """Bound a model-produced string, visibly, and drop control characters."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = _CONTROL_CHARS.sub("", text).strip()
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + _TRUNCATED
    return text


def _clip_list(values, max_items: int, max_chars: int) -> list[str]:
    out = []
    for value in list(values or [])[:max_items]:
        clipped = _clip(value, max_chars)
        if clipped:
            out.append(clipped)
    return out


def _plain(value) -> str | None:
    """Enum-or-string to plain string (ORM rows carry Enum members)."""
    if value is None:
        return None
    return str(getattr(value, "value", value))


def normalise_finding(finding, fallback_id: str) -> dict:
    """Copy the handful of fields AI assist uses out of an ORM row or a dict.

    Deliberately a copy of named fields: raw_output, notes, assignee, status
    and everything else on a finding are never read, so they cannot be sent.
    """
    get = finding.get if isinstance(finding, dict) else lambda k, d=None: getattr(finding, k, d)
    severity = (_plain(get("severity")) or "INFO").upper()
    out = {
        "id": str(get("id") or fallback_id),
        "title": get("title") or get("check") or "Untitled",
        "severity": severity if severity in SEVERITY_RANK else "INFO",
        "source": get("source") or "unknown",
        "cve_id": get("cve_id"),
        "cwe_id": get("cwe_id"),
        "owasp_category": get("owasp_category"),
        "description": get("description"),
        "evidence": get("evidence"),
        "remediation": get("remediation"),
        "fingerprint": get("fingerprint"),
    }
    if not out["fingerprint"]:
        out["fingerprint"] = finding_fingerprint(out)
    return out


def normalise_findings(findings) -> list[dict]:
    return [normalise_finding(f, f"finding-{i + 1}") for i, f in enumerate(findings or [])]


@dataclass
class PreparedFindings:
    items: list[dict] = field(default_factory=list)       # what is sent
    ref_to_id: dict[str, str] = field(default_factory=dict)
    omitted: int = 0                                      # over the per-request cap


def prepare_findings(findings: list[dict], settings=None) -> PreparedFindings:
    """Build the redacted, capped, ref-keyed finding list that is sent."""
    settings = settings or get_settings()
    max_findings = max(1, int(settings.bulwark_ai_max_findings))
    evidence_bytes = max(0, int(settings.bulwark_ai_max_evidence_bytes))

    # Most severe first, so the cap drops the least important findings — and
    # stable, so equal severities keep scanner order.
    ordered = sorted(
        findings, key=lambda f: -SEVERITY_RANK.get(f.get("severity", "INFO"), 1)
    )
    prepared = PreparedFindings(omitted=max(0, len(ordered) - max_findings))

    for index, f in enumerate(ordered[:max_findings], start=1):
        ref = f"F{index}"
        prepared.ref_to_id[ref] = f["id"]
        item = {
            "ref": ref,
            "title": prepare_untrusted(f.get("title"), _TITLE_BYTES),
            "severity": f.get("severity"),
            "source": prepare_untrusted(f.get("source"), 64),
        }
        for key in ("cve_id", "cwe_id", "owasp_category"):
            if f.get(key):
                item[key] = prepare_untrusted(str(f[key]), 40)
        if f.get("description"):
            item["description"] = prepare_untrusted(f["description"], _DESCRIPTION_BYTES)
        if f.get("evidence"):
            item["evidence"] = prepare_untrusted(f["evidence"], evidence_bytes)
        if f.get("remediation"):
            item["scanner_remediation"] = prepare_untrusted(f["remediation"], _REMEDIATION_BYTES)
        prepared.items.append(item)
    return prepared


# Technology names are matched against a fixed vocabulary, so the "detected
# stack" handed to the model is a list of our own labels — never a string an
# attacker chose.
_STACK_PATTERNS = [
    ("nginx", r"\bnginx\b"),
    ("apache", r"\bapache\b(?!\s+tomcat)"),
    ("tomcat", r"\btomcat\b"),
    ("iis", r"\b(?:microsoft-)?iis\b"),
    ("asp.net", r"\basp\.net\b|\bx-aspnet"),
    ("php", r"\bphp\b"),
    ("express", r"\bexpress\b"),
    ("node.js", r"\bnode\.?js\b"),
    ("next.js", r"\bnext\.js\b"),
    ("django", r"\bdjango\b|\bwsgiserver\b"),
    ("flask", r"\bflask\b|\bwerkzeug\b"),
    ("rails", r"\bruby on rails\b|\bphusion passenger\b|\brails\b"),
    ("spring", r"\bspring(?:\s?boot| framework)\b"),
    ("laravel", r"\blaravel\b"),
    ("wordpress", r"\bwordpress\b|\bwp-content\b"),
    ("drupal", r"\bdrupal\b"),
    ("caddy", r"\bcaddy\b"),
    ("haproxy", r"\bhaproxy\b"),
    ("cloudflare", r"\bcloudflare\b"),
    ("kestrel", r"\bkestrel\b"),
    ("gunicorn", r"\bgunicorn\b"),
    ("uvicorn", r"\buvicorn\b"),
    ("openresty", r"\bopenresty\b"),
    ("traefik", r"\btraefik\b"),
    ("envoy", r"\benvoy\b"),
    ("mysql", r"\bmysql\b|\bmariadb\b"),
    ("postgresql", r"\bpostgres(?:ql)?\b"),
    ("redis", r"\bredis\b"),
    ("mongodb", r"\bmongodb\b"),
    ("openssh", r"\bopenssh\b"),
]
_STACK_COMPILED = [(label, re.compile(pattern, re.IGNORECASE)) for label, pattern in _STACK_PATTERNS]


def detect_stack(findings: list[dict]) -> list[str]:
    """Labels from a fixed vocabulary that appear in the findings' text."""
    haystack = "\n".join(
        f"{f.get('title') or ''}\n{f.get('description') or ''}\n{f.get('evidence') or ''}"
        for f in findings
    )
    return [label for label, pattern in _STACK_COMPILED if pattern.search(haystack)]


def envelope(feature: str, usage: AIUsage, result: dict) -> dict:
    """The stored/returned shape of every AI annotation."""
    return {
        "ai_generated": True,
        "disclaimer": AI_DISCLAIMER,
        "feature": feature,
        "model": usage.model,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "result": result,
    }


# ── 1. Finding triage ────────────────────────────────────────────

def validate_triage(output: schemas.TriageOutput, ref_to_id: dict[str, str]) -> dict:
    """Map refs back to real ids; drop anything that was not in the request.

    A ref the model made up, or one already placed in an earlier group, is
    discarded, and a group left with no valid finding is dropped entirely.
    Findings the model did not place are reported as ungrouped rather than
    silently omitted — the annotation never implies a finding went away.
    """
    seen: set[str] = set()
    dropped = 0
    groups = []
    for group in output.groups[: max(1, len(ref_to_id))]:
        ids = []
        for ref in group.finding_refs:
            real = ref_to_id.get(ref.strip()) if isinstance(ref, str) else None
            if real is None or real in seen:
                dropped += 1
                continue
            seen.add(real)
            ids.append(real)
        if not ids:
            continue
        groups.append({
            "finding_ids": ids,
            "root_cause": _clip(group.root_cause, 300),
            "impact_note": _clip(group.impact_note, 600),
            "verdict": group.verdict,
            "verdict_reason": _clip(group.verdict_reason, 600),
            "confidence": group.confidence,
        })
    return {
        "groups": groups,
        "ungrouped_finding_ids": [i for i in ref_to_id.values() if i not in seen],
        "dropped_references": dropped,
    }


async def triage_findings(findings, *, settings=None, client=None) -> tuple[dict, AIUsage, dict]:
    """Group duplicates, flag likely false positives, and add impact notes.

    Returns (annotation, usage, stats). `stats` holds counts for the audit log.
    """
    settings = settings or get_settings()
    normalised = normalise_findings(findings)
    prepared = prepare_findings(normalised, settings)
    user = prompts.build_user_message(
        "Triage the findings in the data block.",
        {"findings": prepared.items, "findings_not_shown": prepared.omitted},
    )
    output, usage = await call_structured(
        feature="triage", system=prompts.TRIAGE_SYSTEM, user_content=user,
        output_model=schemas.TriageOutput, max_tokens=16000,
        settings=settings, client=client,
    )
    result = validate_triage(output, prepared.ref_to_id)
    result["findings_analysed"] = len(prepared.items)
    result["findings_not_analysed"] = prepared.omitted
    stats = {"findings_sent": len(prepared.items), "findings_omitted": prepared.omitted}
    return envelope("triage", usage, result), usage, stats


# ── 2. Fix suggestions ───────────────────────────────────────────

_LANGUAGE = re.compile(r"^[a-z0-9+#.\-]{1,20}$")


def validate_fixes(output: schemas.FixOutput, ref_to_id: dict[str, str]) -> dict:
    seen: set[str] = set()
    limit = max(1, len(ref_to_id))
    dropped = max(0, len(output.suggestions) - limit)
    suggestions = []
    for s in output.suggestions[:limit]:
        real = ref_to_id.get(s.finding_ref.strip()) if isinstance(s.finding_ref, str) else None
        if real is None or real in seen:
            dropped += 1
            continue
        seen.add(real)
        language = (s.example_language or "").strip().lower()
        suggestions.append({
            "finding_id": real,
            "summary": _clip(s.summary, 600),
            "steps": _clip_list(s.steps, 8, 400),
            "example_language": language if _LANGUAGE.match(language) else "text",
            "example_code": _clip(s.example_code, 3000),
            "caveats": _clip(s.caveats, 600),
        })
    return {
        "suggestions": suggestions,
        "findings_without_suggestion": [i for i in ref_to_id.values() if i not in seen],
        "dropped_references": dropped,
    }


async def suggest_fixes(
    findings, *, stack_context=None, stack_hint: str | None = None,
    settings=None, client=None,
) -> tuple[dict, AIUsage, dict]:
    """Remediation with a code/config example for each finding given.

    `stack_context` is an optional wider set of findings (typically the whole
    scan) used only to detect the technology stack locally; it is not sent.
    """
    settings = settings or get_settings()
    normalised = normalise_findings(findings)
    prepared = prepare_findings(normalised, settings)
    stack = detect_stack(normalise_findings(stack_context) if stack_context else normalised)
    data = {
        "findings": prepared.items,
        "findings_not_shown": prepared.omitted,
        "detected_stack": stack,
    }
    if stack_hint and stack_hint.strip():
        data["user_stack_hint"] = prepare_untrusted(
            stack_hint.strip()[:MAX_STACK_HINT_CHARS], MAX_STACK_HINT_CHARS * 4
        )
    user = prompts.build_user_message(
        "Write a fix suggestion for each finding in the data block.", data
    )
    output, usage = await call_structured(
        feature="fix", system=prompts.FIX_SYSTEM, user_content=user,
        output_model=schemas.FixOutput, max_tokens=16000,
        settings=settings, client=client,
    )
    result = validate_fixes(output, prepared.ref_to_id)
    result["detected_stack"] = stack
    result["findings_not_analysed"] = prepared.omitted
    stats = {"findings_sent": len(prepared.items), "findings_omitted": prepared.omitted}
    return envelope("fix", usage, result), usage, stats


# ── 3. Scan-diff narrative ───────────────────────────────────────

_DIFF_ITEMS_PER_BUCKET = 40


def _diff_item(f: dict) -> dict:
    return {
        "id": f["id"], "title": f["title"], "severity": f["severity"],
        "source": f["source"], "cve_id": f.get("cve_id"),
    }


def _diff_sort_key(f: dict):
    return (-SEVERITY_RANK.get(f["severity"], 1), str(f["title"]).lower(), f["id"])


def compute_scan_diff(base_findings, head_findings) -> dict:
    """Deterministic diff of two scans, keyed on the cross-scan fingerprint.

    This — not the model — decides what is new, fixed and still open. The
    narrative is prose about this result and is returned next to it, so a
    reader can always check one against the other.
    """
    base = {}
    for f in normalise_findings(base_findings):
        base.setdefault(f["fingerprint"], f)
    head = {}
    for f in normalise_findings(head_findings):
        head.setdefault(f["fingerprint"], f)

    new = sorted((f for fp, f in head.items() if fp not in base), key=_diff_sort_key)
    fixed = sorted((f for fp, f in base.items() if fp not in head), key=_diff_sort_key)
    still_open = sorted((f for fp, f in head.items() if fp in base), key=_diff_sort_key)

    def _by_severity(rows):
        counts: dict[str, int] = {}
        for f in rows:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return counts

    return {
        "counts": {"new": len(new), "fixed": len(fixed), "still_open": len(still_open)},
        "by_severity": {
            "new": _by_severity(new),
            "fixed": _by_severity(fixed),
            "still_open": _by_severity(still_open),
        },
        "new": [_diff_item(f) for f in new],
        "fixed": [_diff_item(f) for f in fixed],
        "still_open": [_diff_item(f) for f in still_open],
    }


def _diff_payload(diff: dict) -> dict:
    """The slice of the diff that is sent: counts plus capped, redacted titles."""
    def _bucket(rows):
        shown = [
            {
                "title": prepare_untrusted(r["title"], _TITLE_BYTES),
                "severity": r["severity"],
                "source": prepare_untrusted(r["source"], 64),
                **({"cve_id": prepare_untrusted(str(r["cve_id"]), 40)} if r.get("cve_id") else {}),
            }
            for r in rows[:_DIFF_ITEMS_PER_BUCKET]
        ]
        return {"findings": shown, "not_shown": max(0, len(rows) - len(shown))}

    return {
        "counts": diff["counts"],
        "by_severity": diff["by_severity"],
        "new": _bucket(diff["new"]),
        "fixed": _bucket(diff["fixed"]),
        "still_open": _bucket(diff["still_open"]),
    }


async def narrate_diff(diff: dict, *, settings=None, client=None) -> tuple[dict, AIUsage, dict]:
    """Prose about an already-computed diff. The diff itself is not altered."""
    settings = settings or get_settings()
    user = prompts.build_user_message(
        "Write the narrative for the scan diff in the data block.", _diff_payload(diff)
    )
    output, usage = await call_structured(
        feature="diff", system=prompts.DIFF_SYSTEM, user_content=user,
        output_model=schemas.DiffNarrativeOutput, max_tokens=8000,
        settings=settings, client=client,
    )
    result = {
        "headline": _clip(output.headline, 200),
        "narrative": _clip(output.narrative, 2500),
    }
    stats = {"findings_sent": sum(
        min(len(diff[k]), _DIFF_ITEMS_PER_BUCKET) for k in ("new", "fixed", "still_open")
    )}
    return envelope("diff", usage, result), usage, stats


# ── 4. Authenticated-scan helper ─────────────────────────────────

# Attributes that describe a form's structure. `value` is absent on purpose:
# it is where CSRF tokens and pre-filled credentials live.
_FORM_ATTRS = {
    "form": ("action", "method", "id", "name", "enctype"),
    "input": ("name", "type", "id", "autocomplete", "placeholder", "required"),
    "button": ("type", "name", "id"),
    "select": ("name", "id"),
    "textarea": ("name", "id"),
}
_MAX_FORM_ELEMENTS = 60


class _FormSkeleton(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements: list[dict] = []

    def handle_starttag(self, tag, attrs):
        if tag not in _FORM_ATTRS or len(self.elements) >= _MAX_FORM_ELEMENTS:
            return
        allowed = _FORM_ATTRS[tag]
        element = {"tag": tag}
        for name, value in attrs:
            if name in allowed:
                element[name] = redact_text("" if value is None else str(value))[:200]
        self.elements.append(element)

    handle_startendtag = handle_starttag


def reduce_login_form(html: str | None) -> list[dict]:
    """Reduce pasted HTML to a skeleton of form controls.

    Only tag names and a fixed set of structural attributes survive. Page
    text, scripts, comments, hidden-field values and anything else in the
    paste are discarded before the model sees it.
    """
    if not html:
        return []
    parser = _FormSkeleton()
    try:
        parser.feed(html[:MAX_LOGIN_FORM_CHARS])
        parser.close()
    except Exception:
        # A paste too malformed to parse contributes nothing rather than
        # falling back to sending it raw.
        return parser.elements
    return parser.elements


_COOKIE_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def _header_rules():
    # The proposal is held to the same rules the credential API enforces, by
    # importing them rather than restating them, so the two cannot drift.
    from app.routers.credentials import _ALLOWED_HEADER, _FORBIDDEN_HEADERS
    return _ALLOWED_HEADER, _FORBIDDEN_HEADERS


def validate_auth_proposal(output: schemas.AuthProposalOutput, header_rules=None) -> dict:
    """Turn the model's proposal into a config the credential API would accept.

    The returned config never contains a secret: `secret` is absent, and the
    caller is told to supply it themselves through the credential endpoint.
    """
    allowed_header, forbidden_headers = header_rules or _header_rules()
    auth_type = output.auth_type
    header_name = None
    notes: list[str] = []

    if auth_type == "header":
        candidate = (output.header_name or "").strip()
        if allowed_header.match(candidate) and candidate.lower() not in forbidden_headers:
            header_name = candidate
        else:
            # An unusable header name leaves nothing safe to propose.
            auth_type = "unsupported"
            notes.append(
                "The suggested header name is not one Bulwark accepts for a "
                "credential, so no configuration is proposed."
            )

    config = None
    if auth_type != "unsupported":
        config = {"auth_type": auth_type, "header_name": header_name}

    cookie_names = [
        name.strip() for name in (output.cookie_names or [])[:10]
        if isinstance(name, str) and _COOKIE_NAME.match(name.strip())
    ] if auth_type == "cookie" else []

    return {
        "supported": config is not None,
        # Matches the body of PUT /api/credentials/assets/{asset_id}/credential
        # minus `secret`, which only the user supplies.
        "proposed_config": config,
        "cookie_names": cookie_names,
        "how_to_obtain_value": _clip_list(output.how_to_obtain_value, 8, 400),
        "caveats": _clip_list(output.caveats, 8, 400) + notes,
        "explanation": _clip(output.explanation, 1200),
        "confidence": output.confidence,
        "next_step": (
            "Review this proposal. Nothing has been saved and no scan has been "
            "started. To use it, send the config together with the secret value "
            "you obtained yourself to PUT /api/credentials/assets/{asset_id}/credential."
        ),
    }


async def propose_auth_config(
    description: str, login_form_html: str | None = None, *,
    settings=None, client=None, header_rules=None,
) -> tuple[dict, AIUsage, dict]:
    """Propose a scan credential configuration from a described login flow.

    Returns a proposal only. It stores nothing, reads no stored credential and
    starts no scan.
    """
    settings = settings or get_settings()
    skeleton = reduce_login_form(login_form_html)
    data = {
        # Users paste real passwords into free-text boxes; redact like any
        # other untrusted text before it leaves.
        "login_flow_description": prepare_untrusted(
            (description or "")[:MAX_AUTH_DESCRIPTION_CHARS], MAX_AUTH_DESCRIPTION_CHARS * 4
        ),
        "login_form_skeleton": skeleton,
    }
    user = prompts.build_user_message(
        "Propose a Bulwark scan authentication configuration for the login flow "
        "described in the data block.", data,
    )
    output, usage = await call_structured(
        feature="auth_helper", system=prompts.AUTH_HELPER_SYSTEM, user_content=user,
        output_model=schemas.AuthProposalOutput, max_tokens=8000,
        settings=settings, client=client,
    )
    result = validate_auth_proposal(output, header_rules)
    stats = {"form_elements_sent": len(skeleton)}
    return envelope("auth_helper", usage, result), usage, stats

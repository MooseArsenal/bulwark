"""
AI assist API — optional, advisory, off by default.

Every endpoint here:
  * requires an authenticated user and resolves their organisation through the
    same dependencies as the rest of the API;
  * loads scans and findings with an org_id filter, so another organisation's
    ids are indistinguishable from ids that do not exist (404);
  * answers 503 "AI assist is not configured" unless the operator has set both
    ANTHROPIC_API_KEY and BULWARK_AI_ENABLED;
  * spends one unit of the organisation's daily quota before contacting the
    model, and writes an audit record (who, which feature, token counts —
    never content) whatever the outcome.

Nothing here writes to a Finding. Results are stored in ai_annotations and
returned as JSON labelled `ai_generated`; clients must render them as text.
"""
import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.audit import audit_log
from app.core.auth import get_current_org, get_current_user, require_analyst
from app.database import get_db
from app.models import AIAnnotation, Finding, Organisation, Scan, ScanStatus, User
from app.services.ai import features, quota
from app.services.ai.client import (
    NOT_CONFIGURED_MESSAGE,
    AIAssistError,
    AIUsage,
    ai_configured,
)

logger = structlog.get_logger()
router = APIRouter()

# Upper bound on rows loaded for one request, independent of how many are
# sent to the model (BULWARK_AI_MAX_FINDINGS).
_MAX_FINDINGS_LOADED = 2000


# ── Request bodies (every free-text field is length-bounded) ─────

class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FixRequest(_Body):
    stack_hint: str | None = Field(default=None, max_length=features.MAX_STACK_HINT_CHARS)


class DiffRequest(_Body):
    # Scan to compare against. Defaults to the previous completed scan of the
    # same asset/target.
    base_scan_id: str | None = Field(default=None, max_length=64)


class AuthHelperRequest(_Body):
    description: str = Field(min_length=10, max_length=features.MAX_AUTH_DESCRIPTION_CHARS)
    login_form_html: str | None = Field(default=None, max_length=features.MAX_LOGIN_FORM_CHARS)


# ── Shared plumbing ──────────────────────────────────────────────

_redis_client = None


async def get_ai_redis():
    """Redis handle for the quota counter. A dependency so tests can replace it."""
    global _redis_client
    if _redis_client is None:
        import redis.asyncio as aioredis
        _redis_client = aioredis.from_url(get_settings().redis_url)
    return _redis_client


def _require_configured() -> None:
    if not ai_configured(get_settings()):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=NOT_CONFIGURED_MESSAGE,
        )


async def _record(
    db: AsyncSession, request: Request, *, org: Organisation, user: User,
    feature: str, outcome: str, usage: AIUsage | None = None,
    resource_type: str | None = None, resource_id: str | None = None,
    stats: dict | None = None,
) -> None:
    """One audit row and one log line per AI call. Metadata only, no content."""
    usage = usage or AIUsage()
    detail = {
        "feature": feature,
        "outcome": outcome,
        "model": usage.model or get_settings().bulwark_llm_model,
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "cache_read_input_tokens": usage.cache_read_input_tokens,
        "cache_creation_input_tokens": usage.cache_creation_input_tokens,
        "request_id": usage.request_id,
        **{k: int(v) for k, v in (stats or {}).items()},
    }
    logger.info(
        "ai.call", org_id=org.id, user_id=user.id,
        resource_type=resource_type, resource_id=resource_id, **detail,
    )
    await audit_log(
        db, org_id=org.id, user_id=user.id, action=f"ai.{feature}",
        resource_type=resource_type, resource_id=resource_id, detail=detail,
        ip_address=request.client.host if request.client else None,
    )
    # Committed here, not left to the request teardown: an HTTPException
    # raised afterwards rolls the session back, and a refused or failed call
    # is exactly the kind that must stay on the audit trail.
    await db.commit()


async def _spend_quota(
    db: AsyncSession, request: Request, redis, *, org: Organisation, user: User,
    feature: str, resource_type: str | None = None, resource_id: str | None = None,
) -> None:
    limit = int(get_settings().bulwark_ai_daily_quota)
    try:
        await quota.reserve(redis, org.id, limit)
    except quota.QuotaExceeded:
        await _record(db, request, org=org, user=user, feature=feature,
                      outcome="quota_exceeded",
                      resource_type=resource_type, resource_id=resource_id)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Daily AI assist quota ({limit} calls per organisation) reached. "
                   "It resets at 00:00 UTC.",
        )
    except quota.QuotaUnavailable:
        await _record(db, request, org=org, user=user, feature=feature,
                      outcome="quota_unavailable",
                      resource_type=resource_type, resource_id=resource_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI assist is temporarily unavailable (usage quota could not be "
                   "checked). Scan results are unaffected.",
        )


async def _fail(
    db: AsyncSession, request: Request, exc: AIAssistError, *, org: Organisation,
    user: User, feature: str, resource_type: str | None = None,
    resource_id: str | None = None,
):
    await _record(db, request, org=org, user=user, feature=feature,
                  outcome=exc.reason, usage=exc.usage,
                  resource_type=resource_type, resource_id=resource_id)
    # Both cases are 503: the feature is unavailable, the API is not broken.
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.public_message,
    )


async def _get_scan(db: AsyncSession, scan_id: str, org: Organisation) -> Scan:
    scan = (await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.org_id == org.id)
    )).scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def _require_completed(scan: Scan) -> None:
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="AI assist is only available for completed scans.",
        )


async def _scan_findings(
    db: AsyncSession, scan: Scan, org: Organisation, *, limit: int | None = _MAX_FINDINGS_LOADED,
) -> list[Finding]:
    q = (
        select(Finding)
        .where(Finding.scan_id == scan.id, Finding.org_id == org.id)
        .order_by(Finding.first_seen, Finding.id)
    )
    if limit is not None:
        q = q.limit(limit)
    return list((await db.execute(q)).scalars().all())


async def _get_finding(db: AsyncSession, finding_id: str, org: Organisation) -> Finding:
    finding = (await db.execute(
        select(Finding).where(Finding.id == finding_id, Finding.org_id == org.id)
    )).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


async def _latest_annotation(
    db: AsyncSession, org: Organisation, *, feature: str, scan_id: str | None = None,
    finding_id: str | None = None,
) -> AIAnnotation | None:
    q = select(AIAnnotation).where(
        AIAnnotation.org_id == org.id, AIAnnotation.feature == feature
    )
    if scan_id is not None:
        q = q.where(AIAnnotation.scan_id == scan_id)
    if finding_id is not None:
        q = q.where(AIAnnotation.finding_id == finding_id)
    return (await db.execute(
        q.order_by(desc(AIAnnotation.created_at)).limit(1)
    )).scalars().first()


async def _store(
    db: AsyncSession, *, org: Organisation, user: User, scan_id: str,
    finding_id: str | None, feature: str, annotation: dict, usage: AIUsage,
) -> AIAnnotation:
    row = AIAnnotation(
        org_id=org.id, scan_id=scan_id, finding_id=finding_id, feature=feature,
        model=usage.model[:128], payload=annotation,
        input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
        created_by_id=user.id,
    )
    db.add(row)
    await db.flush()
    return row


def _serialise(row: AIAnnotation) -> dict:
    return {
        "annotation_id": row.id,
        "scan_id": row.scan_id,
        "finding_id": row.finding_id,
        "created_at": row.created_at,
        **row.payload,
    }


# ── Status ───────────────────────────────────────────────────────

@router.get("/status")
async def ai_status(
    user: User = Depends(get_current_user),
    org: Organisation = Depends(get_current_org),
    redis=Depends(get_ai_redis),
):
    """Whether AI assist is usable, and how much of today's quota is left."""
    settings = get_settings()
    enabled = ai_configured(settings)
    remaining = None
    if enabled:
        try:
            remaining = await quota.remaining(redis, org.id, int(settings.bulwark_ai_daily_quota))
        except quota.QuotaUnavailable:
            remaining = None
    return {
        "enabled": enabled,
        "model": settings.bulwark_llm_model if enabled else None,
        "daily_quota": int(settings.bulwark_ai_daily_quota) if enabled else None,
        "remaining_today": remaining,
        "detail": None if enabled else NOT_CONFIGURED_MESSAGE,
    }


# ── 1. Finding triage ────────────────────────────────────────────

@router.post("/scans/{scan_id}/triage")
async def run_triage(
    scan_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_analyst),
    org: Organisation = Depends(get_current_org),
    redis=Depends(get_ai_redis),
):
    """Group duplicate findings, flag likely false positives, add impact notes.

    Stores an annotation beside the scan. Findings are read, never written:
    nothing is deleted, hidden, re-statused or re-scored.
    """
    _require_configured()
    scan = await _get_scan(db, scan_id, org)
    _require_completed(scan)
    findings = await _scan_findings(db, scan, org)
    if not findings:
        raise HTTPException(status_code=409, detail="This scan has no findings to triage.")

    ctx = dict(org=org, user=user, feature="triage", resource_type="scan", resource_id=scan.id)
    await _spend_quota(db, request, redis, **ctx)
    try:
        annotation, usage, stats = await features.triage_findings(findings)
    except AIAssistError as exc:
        await _fail(db, request, exc, **ctx)

    row = await _store(db, org=org, user=user, scan_id=scan.id, finding_id=None,
                       feature="triage", annotation=annotation, usage=usage)
    await _record(db, request, outcome="ok", usage=usage, stats=stats, **ctx)
    return _serialise(row)


@router.get("/scans/{scan_id}/triage")
async def get_triage(
    scan_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    org: Organisation = Depends(get_current_org),
):
    """The most recent stored triage annotation for a scan. No model call."""
    scan = await _get_scan(db, scan_id, org)
    row = await _latest_annotation(db, org, feature="triage", scan_id=scan.id)
    if not row:
        raise HTTPException(status_code=404, detail="No AI triage has been run for this scan.")
    return _serialise(row)


# ── 2. Fix suggestions ───────────────────────────────────────────

@router.post("/findings/{finding_id}/fix")
async def suggest_fix(
    finding_id: str,
    request: Request,
    body: FixRequest | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_analyst),
    org: Organisation = Depends(get_current_org),
    redis=Depends(get_ai_redis),
):
    """A concise remediation with a code/config example for one finding."""
    _require_configured()
    finding = await _get_finding(db, finding_id, org)
    scan = await _get_scan(db, finding.scan_id, org)
    # The rest of the scan is used only to recognise the stack locally
    # (server banners and the like); it is not sent.
    siblings = await _scan_findings(db, scan, org)

    ctx = dict(org=org, user=user, feature="fix", resource_type="finding", resource_id=finding.id)
    await _spend_quota(db, request, redis, **ctx)
    try:
        annotation, usage, stats = await features.suggest_fixes(
            [finding], stack_context=siblings,
            stack_hint=body.stack_hint if body else None,
        )
    except AIAssistError as exc:
        await _fail(db, request, exc, **ctx)

    row = await _store(db, org=org, user=user, scan_id=scan.id, finding_id=finding.id,
                       feature="fix", annotation=annotation, usage=usage)
    await _record(db, request, outcome="ok", usage=usage, stats=stats, **ctx)
    return _serialise(row)


@router.get("/findings/{finding_id}/fix")
async def get_fix(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    org: Organisation = Depends(get_current_org),
):
    """The most recent stored fix suggestion for a finding. No model call."""
    finding = await _get_finding(db, finding_id, org)
    row = await _latest_annotation(db, org, feature="fix", finding_id=finding.id)
    if not row:
        raise HTTPException(status_code=404, detail="No AI fix suggestion exists for this finding.")
    return _serialise(row)


# ── 3. Scan-diff narrative ───────────────────────────────────────

def _same_subject(a: Scan, b: Scan) -> bool:
    """True when two scans are of the same asset (or, unlinked, same target)."""
    if a.asset_id or b.asset_id:
        return a.asset_id is not None and a.asset_id == b.asset_id
    return (a.target or "").lower() == (b.target or "").lower()


@router.post("/scans/{scan_id}/diff-narrative")
async def diff_narrative(
    scan_id: str,
    request: Request,
    body: DiffRequest | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_analyst),
    org: Organisation = Depends(get_current_org),
    redis=Depends(get_ai_redis),
):
    """What is new, fixed and still open between two scans of one asset.

    The diff is computed here, deterministically, from finding fingerprints
    and returned in full. The model only writes prose about it.
    """
    _require_configured()
    head = await _get_scan(db, scan_id, org)
    _require_completed(head)

    base_scan_id = body.base_scan_id if body else None
    if base_scan_id:
        if base_scan_id == head.id:
            raise HTTPException(status_code=400, detail="A scan cannot be compared with itself.")
        base = await _get_scan(db, base_scan_id, org)
        _require_completed(base)
        if not _same_subject(base, head):
            raise HTTPException(
                status_code=400, detail="Both scans must be of the same asset.",
            )
    else:
        prior = select(Scan).where(
            Scan.org_id == org.id,
            Scan.id != head.id,
            Scan.status == ScanStatus.COMPLETED,
            Scan.created_at < head.created_at,
        )
        prior = prior.where(
            Scan.asset_id == head.asset_id if head.asset_id else Scan.target == head.target
        )
        base = (await db.execute(
            prior.order_by(desc(Scan.created_at)).limit(1)
        )).scalars().first()
        if not base:
            raise HTTPException(
                status_code=404,
                detail="There is no earlier completed scan of this asset to compare with.",
            )

    # Unlimited on purpose: a diff computed from a truncated finding list
    # would report still-open findings as fixed.
    diff = features.compute_scan_diff(
        await _scan_findings(db, base, org, limit=None),
        await _scan_findings(db, head, org, limit=None),
    )

    ctx = dict(org=org, user=user, feature="diff", resource_type="scan", resource_id=head.id)
    await _spend_quota(db, request, redis, **ctx)
    try:
        annotation, usage, stats = await features.narrate_diff(diff)
    except AIAssistError as exc:
        await _fail(db, request, exc, **ctx)

    annotation["base_scan_id"] = base.id
    annotation["head_scan_id"] = head.id
    # The computed diff travels with the prose so the two can be compared.
    annotation["diff"] = diff
    row = await _store(db, org=org, user=user, scan_id=head.id, finding_id=None,
                       feature="diff", annotation=annotation, usage=usage)
    await _record(db, request, outcome="ok", usage=usage, stats=stats, **ctx)
    return _serialise(row)


# ── 4. Authenticated-scan helper ─────────────────────────────────

@router.post("/auth-helper")
async def auth_helper(
    body: AuthHelperRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_analyst),
    org: Organisation = Depends(get_current_org),
    redis=Depends(get_ai_redis),
):
    """Propose a scan credential configuration from a described login flow.

    Returns a proposal for the user to review, and that is all: no credential
    is read, nothing is stored (not the description, not the proposal), and no
    scan is started. The secret itself is never part of the request or reply.
    """
    _require_configured()
    ctx = dict(org=org, user=user, feature="auth_helper")
    await _spend_quota(db, request, redis, **ctx)
    try:
        annotation, usage, stats = await features.propose_auth_config(
            body.description, body.login_form_html
        )
    except AIAssistError as exc:
        await _fail(db, request, exc, **ctx)

    await _record(db, request, outcome="ok", usage=usage, stats=stats, **ctx)
    return annotation

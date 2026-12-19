"""
Siege Tower planning API — optional, stateless, plans only.

Endpoints (mounted under /api):
  GET  /siege/reference                 the engine's vocabulary
  POST /siege/plans                     plans from a Rules of Engagement
  POST /scans/{scan_id}/siege/plans     the same, beside a completed scan

Every endpoint:
  * requires an authenticated analyst or admin, and resolves their
    organisation through the same dependencies as the rest of the API;
  * answers 503 with a clear message when the optional engine is not
    installed (see services/siege_adapter.py);
  * stores nothing — no table, no migration. The only write is an audit
    record of who asked for a plan (metadata, never the plan or the RoE).

The scan route loads the scan and its findings with an org_id filter, so
another organisation's scan id is indistinguishable from one that does not
exist (404).

Nothing here, or in the adapter, runs any step of a plan. The engine has no
network or process access; a plan is text for people to read.
"""
import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import audit_log
from app.core.auth import get_current_org, require_analyst
from app.database import get_db
from app.models import Finding, Organisation, Scan, ScanStatus, User
from app.services import siege_adapter
from app.services.siege_adapter import (
    EngineUnavailable, InvalidEngagement, PlanRequest,
)

logger = structlog.get_logger()
router = APIRouter()

# Upper bound on finding rows read for one request.
_MAX_FINDINGS_LOADED = 2000


def _require_engine() -> None:
    if not siege_adapter.engine_available():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=siege_adapter.NOT_INSTALLED_MESSAGE,
        )


async def _plan(fn, *args) -> dict:
    """Run the (CPU-bound, bounded) planner off the event loop."""
    try:
        return await run_in_threadpool(fn, *args)
    except InvalidEngagement as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except EngineUnavailable:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=siege_adapter.NOT_INSTALLED_MESSAGE,
        )


async def _audit(db: AsyncSession, request: Request, *, org: Organisation, user: User,
                 body: PlanRequest, plan: dict, scan_id: str | None = None) -> None:
    options = (plan.get("result") or {}).get("options") or []
    detail = {
        "objective": body.objective,
        "box_type": body.box_type,
        "plans_returned": len(options),
        "engine_version": plan.get("engine_version"),
    }
    logger.info("siege.plans", org_id=org.id, user_id=user.id, scan_id=scan_id, **detail)
    await audit_log(
        db, org_id=org.id, user_id=user.id, action="siege.plans",
        resource_type="scan" if scan_id else None, resource_id=scan_id, detail=detail,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/siege/reference")
async def siege_reference(
    user: User = Depends(require_analyst),
    org: Organisation = Depends(get_current_org),
):
    """Objectives, box types, platforms, restrictions, tactics and limits."""
    _require_engine()
    return siege_adapter.reference_catalog()


@router.post("/siege/plans")
async def siege_plans(
    body: PlanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_analyst),
    org: Organisation = Depends(get_current_org),
):
    """Ranked attack plans for a Rules of Engagement. Nothing is stored or run."""
    _require_engine()
    plan = await _plan(siege_adapter.generate_plans, body)
    await _audit(db, request, org=org, user=user, body=body, plan=plan)
    return plan


@router.post("/scans/{scan_id}/siege/plans")
async def siege_plans_for_scan(
    scan_id: str,
    body: PlanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_analyst),
    org: Organisation = Depends(get_current_org),
):
    """Plans for a Rules of Engagement, with this scan's findings beside them."""
    _require_engine()

    scan = (await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.org_id == org.id)
    )).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status_code=400, detail="Scan must be completed before planning from it")

    findings = (await db.execute(
        select(Finding)
        .where(Finding.scan_id == scan.id, Finding.org_id == org.id)
        .limit(_MAX_FINDINGS_LOADED)
    )).scalars().all()

    # Summarised here, on the session's own task; only the planner itself
    # (pure, no database objects) goes to the thread pool.
    context = siege_adapter.scan_context(scan, list(findings))
    plan = siege_adapter.annotate_with_scan(
        await _plan(siege_adapter.generate_plans, body), context
    )
    await _audit(db, request, org=org, user=user, body=body, plan=plan, scan_id=scan.id)
    return plan

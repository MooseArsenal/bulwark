import asyncio
from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import require_analyst
from app.core.target_validation import TargetValidationError, validate_target_pinned
from app.models import User
from app.services.osint.scanners import (
    CRTScanner,
    HIBPScanner,
    VirusTotalScanner,
    WaybackScanner,
    WhoisScanner,
)

router = APIRouter()


@router.get("/health")
async def health():
    return {"module": "osint", "status": "ok"}


@router.get("/{target}/full")
async def osint_full(
    target: str,
    user: User = Depends(require_analyst),
):
    """Run all passive OSINT sources against a target in parallel."""
    # Same gate as scans: the lookup resolves the name server-side, so an
    # unvalidated target would let callers probe internal hostnames.
    try:
        target = validate_target_pinned(target).host
    except TargetValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    results = await asyncio.gather(
        WhoisScanner().scan(target),
        CRTScanner().scan(target),
        HIBPScanner().scan(target),
        VirusTotalScanner().scan(target),
        WaybackScanner().scan(target),
        return_exceptions=True,
    )

    def safe(r):
        return r if not isinstance(r, BaseException) else {"error": str(r)}

    return {
        "target": target,
        "whois":      safe(results[0]),
        "crt":        safe(results[1]),
        "hibp":       safe(results[2]),
        "virustotal": safe(results[3]),
        "wayback":    safe(results[4]),
    }

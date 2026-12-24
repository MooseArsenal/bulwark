"""The sample scan: read-only, never stored. See services/sample_scan.py."""
from fastapi import APIRouter, Depends

from app.core.auth import get_current_user
from app.models import User
from app.services import sample_scan

router = APIRouter()


@router.get("")
async def get_sample(user: User = Depends(get_current_user)):
    """One made-up completed scan and its findings, each marked `sample`."""
    return sample_scan.build()

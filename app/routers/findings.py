from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import db
from ..modules import risk

router = APIRouter(prefix="/api/findings", tags=["findings"])


class FindingStatusRequest(BaseModel):
    status: str
    notes: Optional[str] = None


@router.post("/{dork_result_id}/status")
async def set_finding_status(dork_result_id: int, req: FindingStatusRequest):
    if req.status not in db.VALID_FINDING_STATUSES:
        raise HTTPException(status_code=400, detail=f"Status inválido. Use um de: {', '.join(db.VALID_FINDING_STATUSES)}.")
    updated = db.update_finding_status(dork_result_id, req.status, req.notes)
    if not updated:
        raise HTTPException(status_code=404, detail="Finding não encontrado.")
    return {"status": "updated", "finding_status": req.status}


@router.get("/statuses")
async def list_statuses():
    return {"statuses": list(db.VALID_FINDING_STATUSES)}

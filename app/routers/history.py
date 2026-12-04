from __future__ import annotations

from fastapi import APIRouter, HTTPException

from .. import db

router = APIRouter(prefix="/api/history", tags=["history"])


@router.get("")
async def list_history(limit: int = 100):
    return {"analyses": db.list_analyses(limit=limit)}


@router.delete("/{analysis_id}")
async def delete_history_item(analysis_id: int):
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")
    db.delete_analysis(analysis_id)
    return {"status": "deleted"}

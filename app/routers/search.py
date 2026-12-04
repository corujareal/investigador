from __future__ import annotations

from fastapi import APIRouter

from .. import db

router = APIRouter(prefix="/api/search", tags=["search"])


@router.get("")
async def global_search(q: str):
    query = (q or "").strip()
    if len(query) < 2:
        return {"query": query, "analyses": [], "assets": [], "findings": []}

    return {
        "query": query,
        "analyses": db.search_analyses(query),
        "assets": db.search_assets(query),
        "findings": db.search_findings(query),
    }

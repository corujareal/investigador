from __future__ import annotations

import json
import uuid
from typing import List

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse

from .. import db
from ..models import CustomDorkRequest, DorkToggleRequest
from ..modules import dork_engine

router = APIRouter(prefix="/api/dorks", tags=["dorks"])


@router.get("")
async def list_dorks(category: str | None = None):
    dorks = dork_engine.load_all_dorks()
    if category:
        dorks = [d for d in dorks if d.category == category]
    return {"total": len(dorks), "dorks": [d.__dict__ for d in dorks]}


@router.get("/categories")
async def categories():
    return {"categories": dork_engine.list_categories()}


@router.post("/custom")
async def create_custom_dork(payload: CustomDorkRequest):
    dork_id = payload.id or f"CUST-{uuid.uuid4().hex[:10]}"
    db.upsert_custom_dork({
        "id": dork_id,
        "category": payload.category,
        "name": payload.name,
        "template": payload.template,
        "description": payload.description,
        "severity": payload.severity,
        "tags": ",".join(payload.tags),
        "type": "custom",
        "source": "user",
        "active": 1 if payload.active else 0,
    })
    return {"id": dork_id, "status": "saved"}


@router.delete("/custom/{dork_id}")
async def delete_custom_dork(dork_id: str):
    db.delete_custom_dork(dork_id)
    return {"status": "deleted"}


@router.post("/toggle")
async def toggle_dork(payload: DorkToggleRequest):
    db.set_dork_active(payload.dork_id, payload.active)
    return {"status": "updated"}


@router.get("/export")
async def export_dorks():
    dorks = dork_engine.load_all_dorks()
    return JSONResponse(content=[d.__dict__ for d in dorks])


@router.post("/import")
async def import_dorks(payload: List[CustomDorkRequest]):
    count = 0
    for item in payload:
        dork_id = item.id or f"CUST-{uuid.uuid4().hex[:10]}"
        db.upsert_custom_dork({
            "id": dork_id, "category": item.category, "name": item.name,
            "template": item.template, "description": item.description,
            "severity": item.severity, "tags": ",".join(item.tags),
            "type": "custom", "source": "import", "active": 1 if item.active else 0,
        })
        count += 1
    return {"imported": count}

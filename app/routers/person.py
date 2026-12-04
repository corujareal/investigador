from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..models import PersonSearchRequest
from ..modules import person_osint

router = APIRouter(prefix="/api/person", tags=["person"])


@router.post("/search")
async def search_person(req: PersonSearchRequest):
    if not any([req.name, req.username, req.email, req.organization]):
        raise HTTPException(status_code=400, detail="Informe ao menos um identificador público (nome, username, e-mail ou organização).")

    groups = person_osint.build_person_queries(
        name=req.name, username=req.username, email=req.email,
        organization=req.organization, domain=req.domain,
    )
    return {
        group: [q.__dict__ for q in queries]
        for group, queries in groups.items()
    }

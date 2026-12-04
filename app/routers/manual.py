from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import db
from ..modules import dork_engine, normalizer, search_providers

router = APIRouter(prefix="/api/manual", tags=["manual"])


class ManualStartRequest(BaseModel):
    target: str


class ManualMarkRequest(BaseModel):
    dork_id: str
    result_count: int


@router.post("/start")
async def start_manual(req: ManualStartRequest):
    normalized = normalizer.normalize_target(req.target)
    if normalized.target_type == "invalid":
        raise HTTPException(status_code=400, detail=normalized.error or "Alvo inválido.")
    danger = normalizer.is_dangerous_target(normalized)
    if danger:
        raise HTTPException(status_code=400, detail=danger)
    domain = normalized.domain or normalized.ip
    if not domain:
        raise HTTPException(status_code=400, detail="Não foi possível determinar um domínio ou IP.")

    analysis_id = db.create_manual_analysis(domain, normalized.target_type)
    return {"analysis_id": analysis_id, "target": domain, "target_type": normalized.target_type}


def _recompute_summary(analysis_id: int, domain: str, total_dorks: int) -> dict:
    marked = db.get_marked_dork_map(analysis_id)
    by_severity = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    all_dorks = {d.id: d for d in dork_engine.load_all_dorks()}
    results_count = 0
    for dork_id, info in marked.items():
        if info["result_count"] > 0:
            results_count += 1
            d = all_dorks.get(dork_id)
            if d:
                by_severity[d.severity] = by_severity.get(d.severity, 0) + 1
    summary = {
        "mode": "manual",
        "target": domain,
        "total_dorks": total_dorks,
        "analyzed": len(marked),
        "results": results_count,
        "no_results": len(marked) - results_count,
        "by_severity": by_severity,
        "provider": "manual",
    }
    db.update_analysis_summary(analysis_id, summary)
    return summary


@router.get("/{analysis_id}/dorks")
async def list_manual_dorks(
    analysis_id: int,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 200,
    offset: int = 0,
):
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")
    domain = analysis["target"]

    all_dorks = [d for d in dork_engine.load_all_dorks() if d.active]
    if category:
        all_dorks = [d for d in all_dorks if d.category == category]
    if severity:
        all_dorks = [d for d in all_dorks if d.severity == severity]
    if search:
        s = search.lower()
        all_dorks = [d for d in all_dorks if s in d.name.lower() or s in d.template.lower() or s in d.description.lower()]

    total_filtered = len(all_dorks)
    page = all_dorks[offset: offset + limit]

    marked = db.get_marked_dork_map(analysis_id)

    items = []
    for d in page:
        query = dork_engine._render_query(d.template, domain)
        mark = marked.get(d.id)
        items.append({
            "dork_id": d.id,
            "category": d.category,
            "name": d.name,
            "description": d.description,
            "severity": d.severity,
            "query": query,
            "search_url": search_providers.build_search_url(query, "duckduckgo"),
            "marked_result_count": mark["result_count"] if mark else None,
        })

    return {
        "target": domain,
        "total_dorks": len(dork_engine.load_all_dorks()),
        "total_filtered": total_filtered,
        "offset": offset,
        "limit": limit,
        "items": items,
        "marked_count": len(marked),
    }


@router.post("/{analysis_id}/mark")
async def mark_manual_dork(analysis_id: int, req: ManualMarkRequest):
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")

    all_dorks = {d.id: d for d in dork_engine.load_all_dorks()}
    dork = all_dorks.get(req.dork_id)
    if not dork:
        raise HTTPException(status_code=404, detail="Dork não encontrado na base.")

    domain = analysis["target"]
    query = dork_engine._render_query(dork.template, domain)
    db.upsert_manual_dork_result(analysis_id, {
        "dork_id": dork.id,
        "category": dork.category,
        "severity": dork.severity,
        "query": query,
        "search_url": search_providers.build_search_url(query, "duckduckgo"),
        "description": dork.description,
    }, req.result_count)

    summary = _recompute_summary(analysis_id, domain, len(all_dorks))
    return {"status": "saved", "summary": summary}


@router.delete("/{analysis_id}/mark/{dork_id}")
async def unmark_manual_dork(analysis_id: int, dork_id: str):
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")
    db.delete_manual_dork_result(analysis_id, dork_id)
    all_dorks = dork_engine.load_all_dorks()
    summary = _recompute_summary(analysis_id, analysis["target"], len(all_dorks))
    return {"status": "unmarked", "summary": summary}

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from .. import db
from ..modules import exporter, risk

router = APIRouter(prefix="/api/export", tags=["export"])

MEDIA_TYPES = {
    "json": "application/json",
    "csv": "text/csv",
    "html": "text/html",
    "pdf": "application/pdf",
}


def _build_report(analysis_id: int) -> dict:
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")
    evidence = db.get_evidence(analysis_id)
    dork_results = db.get_dork_results(analysis_id, only_with_results=False)
    assets = db.list_assets(analysis_id)
    provider_results = db.get_provider_results(analysis_id)
    coverage = db.compute_coverage(analysis_id)

    technologies = []
    subdomain_entries = []
    dns_info = {}
    whois_info = {}
    for e in evidence:
        import json as _json
        detail = _json.loads(e["detail_json"]) if e["detail_json"] else {}
        if e["module"] == "techfingerprint":
            technologies = detail.get("findings", [])
        elif e["module"] == "subdomains":
            subdomain_entries = detail.get("entries", [])
        elif e["module"] == "dns":
            dns_info = detail
        elif e["module"] == "whois_rdap":
            whois_info = detail

    dork_summary = (__import__("json").loads(analysis["summary_json"]) if analysis["summary_json"] else {})

    limitations: list[str] = []
    for p in provider_results:
        if p["status"] == "TIMEOUT":
            limitations.append(f"O provider '{p['provider']}' expirou por tempo limite (timeout) — os dados desse provider podem estar incompletos ou ausentes.")
        elif p["status"] == "FAILED":
            limitations.append(f"O provider '{p['provider']}' falhou: {p['error'] or 'erro desconhecido'}.")
        elif p["status"] == "UNAVAILABLE":
            limitations.append(f"O provider '{p['provider']}' não estava disponível/configurado: {p['error'] or ''}.")
    if dork_summary.get("circuit_breaker_tripped"):
        limitations.append("A verificação automática de dorks foi interrompida por bloqueio persistente do buscador — os resultados de dorks são parciais.")
    if dork_summary.get("manually_stopped"):
        limitations.append("A verificação de dorks foi interrompida manualmente pelo usuário — os resultados são parciais.")
    if dork_summary.get("provider") == "none":
        limitations.append("Nenhum provedor de verificação de dorks estava ativo — as consultas foram geradas mas não verificadas automaticamente.")
    if not limitations:
        limitations.append("Nenhuma limitação relevante identificada nesta análise.")

    risk_summary = risk.aggregate_risk([
        risk.compute_finding_risk(r["severity"], r["category"], r.get("finding_status", "NEW"))
        for r in dork_results if r["result_count"] > 0
    ])

    return {
        "target": analysis["target"],
        "created_at": analysis["created_at"],
        "dork_summary": dork_summary,
        "dork_results": dork_results,
        "technologies": technologies,
        "subdomains": subdomain_entries,
        "dns": dns_info,
        "whois": whois_info,
        "assets": assets,
        "asset_counts": db.count_assets_by_type(analysis_id),
        "provider_results": provider_results,
        "coverage": coverage,
        "limitations": limitations,
        "risk_summary": risk_summary,
    }


@router.get("/{analysis_id}/{fmt}")
async def export_report(analysis_id: int, fmt: str):
    fmt = fmt.lower()
    if fmt not in MEDIA_TYPES:
        raise HTTPException(status_code=400, detail="Formato inválido. Use json, csv, html ou pdf.")

    report = _build_report(analysis_id)

    if fmt == "json":
        content = exporter.to_json(report)
    elif fmt == "csv":
        content = exporter.to_csv(report)
    elif fmt == "html":
        content = exporter.to_html(report)
    else:
        content = exporter.to_pdf(report)

    filename = f"investigador_{report['target']}_{analysis_id}.{fmt}"
    return Response(
        content=content,
        media_type=MEDIA_TYPES[fmt],
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

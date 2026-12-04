from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Dict

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse

from .. import config, db
from ..models import AnalyzeRequest
from ..modules import cache, correlation, dns_intel, dork_engine, normalizer, provider, risk, subdomains, techfingerprint, whois_rdap

router = APIRouter(prefix="/api/target", tags=["target"])

# Guarda o progresso de análises em execução (em memória — não precisa persistir).
_PROGRESS: Dict[int, Dict[str, Any]] = {}

# Um ScanControl por análise em execução — permite pausar/retomar/parar de
# fora da corrotina que está rodando o scan (chamado a partir de outro
# request HTTP, então precisa ficar em um registro compartilhado).
_CONTROLS: Dict[int, dork_engine.ScanControl] = {}


@router.post("/normalize")
async def normalize(payload: Dict[str, str]):
    raw = payload.get("target", "")
    result = normalizer.normalize_target(raw)
    return result.__dict__


@router.post("/analyze")
async def analyze(req: AnalyzeRequest):
    normalized = normalizer.normalize_target(req.target)
    if normalized.target_type == "invalid":
        raise HTTPException(status_code=400, detail=normalized.error or "Alvo inválido.")

    danger = normalizer.is_dangerous_target(normalized)
    if danger:
        raise HTTPException(status_code=400, detail=danger)

    domain = normalized.domain or normalized.ip
    if not domain:
        raise HTTPException(status_code=400, detail="Não foi possível determinar um domínio ou IP para análise.")

    analysis_id = db.create_analysis(domain, normalized.target_type)
    _PROGRESS[analysis_id] = {"stage": "started", "analyzed": 0, "total": 0}
    _CONTROLS[analysis_id] = dork_engine.ScanControl()

    asyncio.create_task(_run_pipeline(analysis_id, domain, normalized.target_type, req.categories))

    return {"analysis_id": analysis_id, "target": domain, "target_type": normalized.target_type}


async def _run_pipeline(analysis_id: int, domain: str, target_type: str, categories):
    settings = config.load_settings()
    cache_enabled = settings.get("cache_enabled", True)
    dns_result_dict = None
    try:
        # -------- DNS / IP --------
        _PROGRESS[analysis_id]["stage"] = "dns"
        db.upsert_asset(analysis_id, "domain" if target_type == "domain" else "ip", domain, "target", confidence=100, status="UNVERIFIED")

        if target_type == "domain":
            cached = cache.get_cached("dns", domain) if cache_enabled else None
            if cached:
                dns_result_dict = cached
                db.add_provider_result(analysis_id, "dns", "DNS", "OK", 0, None)
            else:
                pr = await provider.run_provider("dns", "DNS", lambda: _collect_dns(domain), timeout=settings["timeout_seconds"])
                db.add_provider_result(analysis_id, pr.provider, pr.category, pr.status, pr.duration_ms, pr.error)
                if pr.ok and pr.data:
                    dns_result_dict = {
                        "ipv4": pr.data.ipv4, "ipv6": pr.data.ipv6, "cname": pr.data.cname,
                        "ns": pr.data.ns, "mx": pr.data.mx, "errors": pr.data.errors,
                    }
                    cache.set_cached("dns", domain, dns_result_dict, settings.get("cache_ttl_dns"))
                elif not pr.ok:
                    db.add_evidence(analysis_id, "dns", "Falha na resolução DNS", 0, "OFFLINE_SOURCE", {"error": pr.error, "status": pr.status})

            if dns_result_dict:
                # SSRF pós-resolução: um domínio público pode resolver para
                # um IP interno (ex.: localtest.me -> 127.0.0.1). Checar só
                # o que o usuário digitou não basta — é preciso validar o
                # que o DNS devolveu, ANTES de qualquer requisição HTTP.
                resolved_ips = dns_result_dict["ipv4"] + dns_result_dict["ipv6"]
                danger = normalizer.any_resolved_ip_is_dangerous(resolved_ips)
                if danger:
                    db.add_evidence(analysis_id, "security", "Scan abortado por segurança", 100,
                                     "OFFLINE_SOURCE", {"reason": danger, "resolved_ips": resolved_ips})
                    _PROGRESS[analysis_id]["stage"] = "error"
                    _PROGRESS[analysis_id]["error"] = danger
                    db.finish_analysis(analysis_id, {"error": danger, "aborted_reason": "internal_ip_after_dns"})
                    return

                db.add_evidence(analysis_id, "dns", f"Resolução DNS para {domain}", 100, "OFFLINE_SOURCE", dns_result_dict)
                for ip in resolved_ips:
                    db.upsert_asset(analysis_id, "ip", ip, "dns", confidence=95, status="UNVERIFIED")
                if dns_result_dict["cname"]:
                    db.upsert_asset(analysis_id, "subdomain", dns_result_dict["cname"], "dns", confidence=80, status="UNVERIFIED")
        else:
            pr = await provider.run_provider("dns", "DNS", lambda: dns_intel.find_domains_for_ip(domain), timeout=settings["timeout_seconds"])
            db.add_provider_result(analysis_id, pr.provider, pr.category, pr.status, pr.duration_ms, pr.error)
            possible_domains = pr.data or []
            db.add_evidence(analysis_id, "dns", f"Domínios associados ao IP {domain}",
                             80 if possible_domains else 0,
                             "OFFLINE_SOURCE", {"domains": possible_domains})
            for d in possible_domains:
                db.upsert_asset(analysis_id, "domain", d, "reverse_dns", confidence=70, status="UNVERIFIED")

        # -------- WHOIS / RDAP --------
        _PROGRESS[analysis_id]["stage"] = "whois"
        if target_type == "domain":
            whois_dict = cache.get_cached("whois", domain) if cache_enabled else None
            if whois_dict:
                db.add_provider_result(analysis_id, "whois_rdap", "RDAP", "OK", 0, None)
            else:
                pr = await provider.run_provider(
                    "whois_rdap", "RDAP", lambda: whois_rdap.lookup_domain(domain, timeout=settings["timeout_seconds"]),
                    timeout=settings["timeout_seconds"] + 2,
                )
                db.add_provider_result(analysis_id, pr.provider, pr.category, pr.status, pr.duration_ms, pr.error)
                if pr.ok and pr.data:
                    whois_dict = pr.data.__dict__
                    cache.set_cached("whois", domain, whois_dict, settings.get("cache_ttl_whois"))
                else:
                    db.add_evidence(analysis_id, "whois_rdap", "WHOIS/RDAP indisponível", 0, "LIVE_PUBLIC_SOURCE", {"error": pr.error, "status": pr.status})

            if whois_dict:
                db.add_evidence(analysis_id, "whois_rdap", f"Registro de domínio ({whois_dict.get('raw_source')})",
                                 90 if whois_dict.get("raw_source") != "none" else 0,
                                 "LIVE_PUBLIC_SOURCE", whois_dict)
                if whois_dict.get("registrar"):
                    db.upsert_asset(analysis_id, "organization", whois_dict["registrar"], "whois_rdap", confidence=85, status="UNVERIFIED")

        # -------- Technology Fingerprinting --------
        _PROGRESS[analysis_id]["stage"] = "technology"
        if target_type == "domain":
            url = f"https://{domain}"
            cname = dns_result_dict.get("cname") if dns_result_dict else ""
            fp_dict = cache.get_cached("technology", domain) if cache_enabled else None
            if fp_dict:
                db.add_provider_result(analysis_id, "techfingerprint", "TECHNOLOGY", "OK", 0, None)
            else:
                pr = await provider.run_provider(
                    "techfingerprint", "TECHNOLOGY",
                    lambda: techfingerprint.fingerprint(url, timeout=settings["timeout_seconds"], cname=cname or ""),
                    timeout=settings["timeout_seconds"] + 2,
                )
                db.add_provider_result(analysis_id, pr.provider, pr.category, pr.status, pr.duration_ms, pr.error)
                if pr.ok and pr.data:
                    fp = pr.data
                    fp_dict = {"url": fp.url, "status_code": fp.status_code,
                               "findings": [f.__dict__ for f in fp.findings], "tls": fp.tls, "error": fp.error}
                    cache.set_cached("technology", domain, fp_dict, settings.get("cache_ttl_technology"))
                else:
                    db.add_evidence(analysis_id, "techfingerprint", "Fingerprinting indisponível", 0, "LIVE_PUBLIC_SOURCE", {"error": pr.error, "status": pr.status})

            if fp_dict:
                db.add_evidence(analysis_id, "techfingerprint", "Tecnologias detectadas",
                                 100 if fp_dict["findings"] else 0, "LIVE_PUBLIC_SOURCE", fp_dict)
                for f in fp_dict["findings"]:
                    db.upsert_asset(analysis_id, "technology", f["technology"], "techfingerprint",
                                     confidence=f["confidence"], status="UNVERIFIED",
                                     metadata={"category": f["category"], "evidence": f["evidence"]})

        # -------- Subdomínios --------
        _PROGRESS[analysis_id]["stage"] = "subdomains"
        if target_type == "domain":
            sub_dict = cache.get_cached("subdomains", domain) if cache_enabled else None
            if sub_dict:
                db.add_provider_result(analysis_id, "crt.sh", "SUBDOMAIN", "OK", 0, None)
            else:
                pr = await provider.run_provider(
                    "crt.sh", "SUBDOMAIN", lambda: subdomains.discover_subdomains(domain, timeout=settings["timeout_seconds"]),
                    timeout=settings["timeout_seconds"] + 4,
                )
                db.add_provider_result(analysis_id, pr.provider, pr.category, pr.status, pr.duration_ms, pr.error)
                if pr.ok and pr.data:
                    sub_result = pr.data
                    sub_dict = {"entries": [e.__dict__ for e in sub_result.entries], "error": sub_result.error}
                    cache.set_cached("subdomains", domain, sub_dict, settings.get("cache_ttl_subdomains"))
                else:
                    db.add_evidence(analysis_id, "subdomains", "Descoberta de subdomínios indisponível", 0, "LIVE_PUBLIC_SOURCE", {"error": pr.error, "status": pr.status})

            if sub_dict:
                db.add_evidence(analysis_id, "subdomains", f"{len(sub_dict['entries'])} subdomínios encontrados",
                                 85 if sub_dict["entries"] else 0, "LIVE_PUBLIC_SOURCE", sub_dict)
                for e in sub_dict["entries"]:
                    db.upsert_asset(analysis_id, "subdomain", e["hostname"], "crt.sh",
                                     confidence=90 if e["status"] == "LIVE" else 60,
                                     status=e["status"], metadata={})

        # -------- Dork Engine --------
        _PROGRESS[analysis_id]["stage"] = "dorks"

        async def progress_cb(analyzed, total):
            _PROGRESS[analysis_id]["analyzed"] = analyzed
            _PROGRESS[analysis_id]["total"] = total

        control = _CONTROLS.get(analysis_id)
        scan = await dork_engine.run_dork_scan(domain, settings, categories, progress_cb=progress_cb, control=control)
        db.bulk_insert_dork_results(analysis_id, scan["results"])

        coverage = db.compute_coverage(analysis_id)
        scan["summary"]["coverage"] = coverage["percent"]
        scan["summary"]["providers_completed"] = coverage["completed"]
        scan["summary"]["providers_total"] = coverage["total"]

        _PROGRESS[analysis_id]["stage"] = "done"
        db.finish_analysis(analysis_id, scan["summary"])
    except Exception as exc:  # pragma: no cover - defensivo, nunca deve travar a pipeline
        _PROGRESS[analysis_id]["stage"] = "error"
        _PROGRESS[analysis_id]["error"] = str(exc)
        db.finish_analysis(analysis_id, {"error": str(exc)})
    finally:
        _CONTROLS.pop(analysis_id, None)


async def _collect_dns(domain: str):
    """dns_intel.resolve_domain é síncrono (usa socket bloqueante) — roda
    em thread separada para não travar o event loop, e para que o
    wrapper de provider consiga aplicar timeout de verdade sobre ela."""
    return await asyncio.get_event_loop().run_in_executor(None, dns_intel.resolve_domain, domain)


@router.get("/analyze/{analysis_id}/progress")
async def get_progress(analysis_id: int):
    progress = _PROGRESS.get(analysis_id)
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")
    control = _CONTROLS.get(analysis_id)
    return {
        "status": analysis["status"],
        "stage": (progress or {}).get("stage", "unknown"),
        "analyzed": (progress or {}).get("analyzed", 0),
        "total": (progress or {}).get("total", 0),
        "error": (progress or {}).get("error"),
        "paused": bool(control and control.paused),
        "stopped": bool(control and control.stopped),
        "can_pause": control is not None and (progress or {}).get("stage") == "dorks",
    }


@router.post("/analyze/{analysis_id}/pause")
async def pause_analysis(analysis_id: int):
    control = _CONTROLS.get(analysis_id)
    if not control:
        raise HTTPException(status_code=404, detail="Nenhum scan em andamento com esse ID (ou já foi concluído).")
    control.pause()
    return {"status": "paused"}


@router.post("/analyze/{analysis_id}/resume")
async def resume_analysis(analysis_id: int):
    control = _CONTROLS.get(analysis_id)
    if not control:
        raise HTTPException(status_code=404, detail="Nenhum scan em andamento com esse ID (ou já foi concluído).")
    control.resume()
    return {"status": "resumed"}


@router.post("/analyze/{analysis_id}/stop")
async def stop_analysis(analysis_id: int):
    control = _CONTROLS.get(analysis_id)
    if not control:
        raise HTTPException(status_code=404, detail="Nenhum scan em andamento com esse ID (ou já foi concluído).")
    control.stop()
    return {"status": "stopped"}


@router.get("/analyze/{analysis_id}")
async def get_analysis_full(analysis_id: int, only_with_results: bool = True, include_false_positives: bool = False, order_by: str = "severity"):
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")
    evidence = db.get_evidence(analysis_id)
    dork_results = db.get_dork_results(analysis_id, only_with_results=only_with_results, include_false_positives=include_false_positives, order_by=order_by)
    for r in dork_results:
        r["risk"] = risk.compute_finding_risk(r["severity"], r["category"], r.get("finding_status", "NEW"))
    assets = db.list_assets(analysis_id)
    provider_results = db.get_provider_results(analysis_id)
    # Risk só faz sentido para achados que RETORNARAM algo — um dork com
    # 0 resultados não é uma exposição de risco nenhum, mesmo que tenha
    # severidade HIGH cadastrada. Sem esse filtro, pedir a análise com
    # only_with_results=False (como o Dashboard faz, para ter contexto
    # completo) inflava o Risk Score somando MILHARES de dorks vazios.
    risk_summary = risk.aggregate_risk([r["risk"] for r in dork_results if r["result_count"] > 0])

    technologies = []
    for e in evidence:
        if e["module"] == "techfingerprint":
            import json as _json
            detail = _json.loads(e["detail_json"]) if e["detail_json"] else {}
            technologies = detail.get("findings", [])
            break
    all_findings_with_results = db.get_dork_results(analysis_id, only_with_results=True, include_false_positives=False)
    correlations = correlation.correlate(technologies, all_findings_with_results)

    return {
        "analysis": analysis,
        "evidence": evidence,
        "dork_results": dork_results,
        "assets": assets,
        "provider_results": provider_results,
        "risk_summary": risk_summary,
        "correlations": correlations,
    }


@router.get("/analyze/{analysis_id}/assets")
async def get_assets(analysis_id: int, type: str | None = None):
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")
    assets = db.list_assets(analysis_id, asset_type=type)
    counts = db.count_assets_by_type(analysis_id)
    return {"assets": assets, "counts": counts, "total": sum(counts.values())}


@router.get("/analyze/{analysis_id}/diff")
async def get_diff(analysis_id: int):
    """Compara esta análise com a análise concluída anterior para o MESMO
    alvo — seções 25/26 da especificação (histórico + timeline): o que
    apareceu de novo, o que sumiu, quantos findings novos/resolvidos."""
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")

    previous = db.get_previous_analysis(analysis["target"], analysis_id)
    if not previous:
        return {"has_previous": False}

    prev_asset_keys = {(a["type"], a["value"]) for a in db.list_assets(previous["id"])}
    curr_assets = db.list_assets(analysis_id)
    curr_asset_keys = {(a["type"], a["value"]) for a in curr_assets}

    new_assets = [a for a in curr_assets if (a["type"], a["value"]) not in prev_asset_keys]
    removed_asset_keys = prev_asset_keys - curr_asset_keys

    prev_findings = db.get_dork_results(previous["id"], only_with_results=True, include_false_positives=True)
    curr_findings = db.get_dork_results(analysis_id, only_with_results=True, include_false_positives=True)
    prev_dork_ids = {r["dork_id"] for r in prev_findings}
    curr_dork_ids = {r["dork_id"] for r in curr_findings}

    new_findings = [r for r in curr_findings if r["dork_id"] not in prev_dork_ids]
    resolved_findings = [r for r in prev_findings if r["dork_id"] not in curr_dork_ids]

    return {
        "has_previous": True,
        "previous_analysis_id": previous["id"],
        "previous_date": previous["created_at"],
        "new_assets": [{"type": a["type"], "value": a["value"]} for a in new_assets],
        "removed_assets": [{"type": t, "value": v} for (t, v) in removed_asset_keys],
        "new_findings": [{"query": r["query"], "category": r["category"], "severity": r["severity"]} for r in new_findings],
        "resolved_findings_count": len(resolved_findings),
    }

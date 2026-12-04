"""
Dork Intelligence Engine.

Carrega toda a base de dorks (built-in + customizados pelo usuário),
aplica o domínio normalizado nos templates, e verifica cada consulta contra
um provedor de busca (por padrão, DuckDuckGo HTML — sem necessidade de
chave de API; ver search_providers.py). O resultado final já vem filtrado
pela camada de banco de dados (`db.get_dork_results`) para mostrar apenas
os dorks que realmente retornaram algo.

A verificação é limitada em concorrência e usa um pequeno atraso entre
requisições, e para sozinha (circuit breaker) se o buscador começar a
bloquear repetidamente — nunca tenta contornar CAPTCHA, girar IP/proxy ou
insistir contra um bloqueio ativo.
"""
from __future__ import annotations

import asyncio
import json
import random
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .. import config, db
from . import search_providers


@dataclass
class DorkDefinition:
    id: str
    category: str
    name: str
    template: str
    description: str
    severity: str
    tags: List[str]
    type: str
    source: str
    active: bool
    evidence_type: str = "EXPOSURE_FOUND"


def load_all_dorks() -> List[DorkDefinition]:
    dorks: List[DorkDefinition] = []
    if config.DORKS_DIR.exists():
        for path in sorted(config.DORKS_DIR.glob("*.json")):
            if path.name.startswith("_"):
                continue
            with open(path, "r", encoding="utf-8") as fh:
                items = json.load(fh)
            for item in items:
                dorks.append(DorkDefinition(**item))

    for row in db.list_custom_dorks():
        dorks.append(DorkDefinition(
            id=row["id"], category=row["category"], name=row["name"],
            template=row["template"], description=row["description"] or "",
            severity=row["severity"], tags=(row["tags"] or "").split(",") if row["tags"] else [],
            type=row["type"], source=row["source"], active=bool(row["active"]),
        ))

    overrides = db.get_dork_overrides()
    for d in dorks:
        if d.id in overrides:
            d.active = overrides[d.id]

    return dorks


def list_categories() -> List[str]:
    categories = set()
    for d in load_all_dorks():
        categories.add(d.category)
    return sorted(categories)


def _render_query(template: str, domain: str) -> str:
    return template.replace("{DOMAIN}", domain)


class ScanControl:
    """Permite pausar/retomar um scan em andamento de fora da corrotina que
    está executando (chamado a partir de um endpoint HTTP separado)."""

    def __init__(self) -> None:
        self.paused = False
        self.stopped = False
        self._resume_event = asyncio.Event()
        self._resume_event.set()

    def pause(self) -> None:
        self.paused = True
        self._resume_event.clear()

    def resume(self) -> None:
        self.paused = False
        self._resume_event.set()

    def stop(self) -> None:
        """Interrompe o scan de vez (os dorks ainda não verificados ficam
        como NOT_VERIFIED, igual a um circuit breaker manual)."""
        self.stopped = True
        self.resume()  # libera quem estiver esperando numa pausa, para poder checar `stopped` e sair

    async def wait_if_paused(self) -> None:
        await self._resume_event.wait()


async def run_dork_scan(
    domain: str,
    settings: Dict[str, Any],
    enabled_categories: Optional[List[str]] = None,
    progress_cb=None,
    control: Optional["ScanControl"] = None,
) -> Dict[str, Any]:
    """Executa (gera + verifica) todos os dorks ativos para o domínio.

    Por padrão a verificação usa o DuckDuckGo HTML (sem necessidade de
    chave de API — ver search_providers.py). Buscadores reais bloqueiam
    tráfego automatizado muito mais rápido do que se imagina, então o
    ritmo aqui é deliberadamente conservador:
      - concorrência baixa e atraso perceptível entre requisições
        (settings.max_concurrent_requests / request_delay_ms);
      - se o buscador sinalizar bloqueio, o scan **pausa** por um tempo de
        recuperação e tenta de novo (até algumas vezes) em vez de desistir
        na primeira falha — isso é o que dá uma chance real de terminar um
        scan de tamanho moderado;
      - só desiste de vez (`circuit_breaker_tripped`) se o bloqueio
        persistir mesmo depois das pausas — nunca tenta contornar isso de
        outra forma (sem trocar de IP, sem resolver CAPTCHA, etc.).

    Retorna um resumo com estatísticas e a lista completa de resultados
    (a camada de API decide o que filtrar para exibição).
    """
    all_dorks = [d for d in load_all_dorks() if d.active]
    if enabled_categories and "*" not in enabled_categories:
        all_dorks = [d for d in all_dorks if d.category in enabled_categories]

    provider = settings.get("search_provider", "duckduckgo")
    max_concurrent = max(1, int(settings.get("max_concurrent_requests", 1)))
    timeout = float(settings.get("timeout_seconds", 10))
    delay_seconds = max(0, int(settings.get("request_delay_ms", 1500))) / 1000.0

    # --- Circuit breaker: taxa de bloqueio numa janela deslizante ---------
    #
    # A versão antiga contava "N falhas SEGUIDAS" com N fixo em 4, não
    # importa a concorrência configurada. Isso é um problema real: com
    # concorrência alta (ex.: 40), várias requisições voltam quase ao mesmo
    # tempo em ordem arbitrária — um punhado de bloqueios por acaso, mesmo
    # que a maioria tenha ido bem, já batia o limiar fixo de 4 e desistia
    # do scan cedo demais (dando a impressão de "pedi 40 simultâneas, só
    # umas 4 rodaram de verdade").
    #
    # Agora a decisão é: nas últimas `window_size` verificações (não
    # necessariamente seguidas), qual fração foi bloqueio? Só desiste se
    # essa fração for alta o bastante — e o tamanho mínimo de amostra
    # antes de sequer considerar desistir escala com a concorrência, pra
    # dar tempo de um "lote" inteiro de requisições simultâneas terminar
    # antes de tirar qualquer conclusão.
    window_size = max(8, max_concurrent * 2)
    min_samples_before_trip = max(4, max_concurrent)
    block_rate_threshold = 0.5
    BACKOFF_SECONDS = 25.0
    MAX_BACKOFF_CYCLES = 2

    semaphore = asyncio.Semaphore(max_concurrent)
    results: List[Dict[str, Any]] = []
    analyzed = 0
    recent_outcomes: deque = deque(maxlen=window_size)  # True = bloqueio confirmado
    backoff_cycles_used = 0
    circuit_breaker_tripped = False
    paused_until = 0.0
    lock = asyncio.Lock()

    async def process(dork: DorkDefinition):
        nonlocal analyzed, backoff_cycles_used, circuit_breaker_tripped, paused_until
        query = _render_query(dork.template, domain)
        search_url = search_providers.build_search_url(query, provider, settings.get("searxng_url", ""))
        record = {
            "dork_id": dork.id,
            "category": dork.category,
            "severity": dork.severity,
            "query": query,
            "search_url": search_url,
            "status": "NOT_VERIFIED",
            "result_count": 0,
            "evidence": {
                "description": dork.description,
                "tags": dork.tags,
                "evidence_type": dork.evidence_type,
                "source": "LIVE_PUBLIC_SOURCE" if provider != "none" else "QUERY_GENERATED",
            },
        }

        async with semaphore:
            # Pausa manual (usuário clicou em "Pausar") — espera até retomar
            # ou até o usuário parar o scan de vez.
            if control is not None:
                await control.wait_if_paused()

            # Se um outro worker acabou de disparar uma pausa de recuperação,
            # espera ela terminar antes de tentar de novo (cooperativo).
            async with lock:
                wait_until = paused_until
            now = asyncio.get_event_loop().time()
            if wait_until > now:
                await asyncio.sleep(wait_until - now)
                if control is not None:
                    await control.wait_if_paused()

            async with lock:
                should_verify = (
                    provider != "none"
                    and not circuit_breaker_tripped
                    and not (control is not None and control.stopped)
                )

            if should_verify:
                if delay_seconds:
                    jitter = delay_seconds * random.uniform(0.8, 1.2)
                    await asyncio.sleep(jitter)
                verification = await search_providers.verify_query(query, settings, timeout=timeout)

                if verification.checked:
                    record["status"] = "RESULTS_FOUND" if verification.result_count > 0 else "NO_RESULTS"
                    record["result_count"] = verification.result_count
                    async with lock:
                        recent_outcomes.append(False)
                else:
                    record["status"] = "VERIFICATION_FAILED"
                    record["evidence"]["verification_error"] = verification.error
                    if verification.blocked:
                        async with lock:
                            recent_outcomes.append(True)
                            if len(recent_outcomes) >= min_samples_before_trip:
                                block_rate = sum(recent_outcomes) / len(recent_outcomes)
                                if block_rate >= block_rate_threshold:
                                    if backoff_cycles_used < MAX_BACKOFF_CYCLES:
                                        backoff_cycles_used += 1
                                        recent_outcomes.clear()
                                        paused_until = asyncio.get_event_loop().time() + BACKOFF_SECONDS
                                        record["evidence"]["backoff"] = (
                                            f"Pausa de {int(BACKOFF_SECONDS)}s — {int(block_rate * 100)}% das últimas "
                                            f"verificações foram bloqueadas (tentativa {backoff_cycles_used}/{MAX_BACKOFF_CYCLES})."
                                        )
                                    else:
                                        circuit_breaker_tripped = True
                    # falhas de rede/timeout genéricas (não confirmadas como
                    # bloqueio) não entram na janela — não são sinal de que
                    # o buscador está bloqueando de propósito.

        async with lock:
            analyzed += 1
            if progress_cb:
                await progress_cb(analyzed, len(all_dorks))
        results.append(record)

    await asyncio.gather(*[process(d) for d in all_dorks])

    with_results = [r for r in results if r["result_count"] > 0]
    no_results = [r for r in results if r["result_count"] == 0 and r["status"] == "NO_RESULTS"]
    not_verified = [r for r in results if r["status"] in ("NOT_VERIFIED", "VERIFICATION_FAILED")]

    by_severity = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for r in with_results:
        by_severity[r["severity"]] = by_severity.get(r["severity"], 0) + 1

    summary = {
        "target": domain,
        "total_dorks": len(all_dorks),
        "analyzed": analyzed,
        "results": len(with_results),
        "no_results": len(no_results),
        "not_verified": len(not_verified),
        "by_severity": by_severity,
        "provider": provider,
        "circuit_breaker_tripped": circuit_breaker_tripped,
        "backoff_cycles_used": backoff_cycles_used,
        "manually_stopped": bool(control is not None and control.stopped),
        "concurrency_used": max_concurrent,
        "circuit_breaker_window_size": window_size,
        "circuit_breaker_min_samples": min_samples_before_trip,
    }

    return {"summary": summary, "results": results}

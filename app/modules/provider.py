"""
Provider Architecture.

Formaliza o que antes eram só funções soltas (dns_intel.resolve_domain,
whois_rdap.lookup_domain, subdomains.discover_subdomains,
techfingerprint.fingerprint) em um contrato comum:

  - toda execução de provider devolve um ProviderResult com status
    estruturado (OK | NO_RESULT | UNAVAILABLE | FAILED | TIMEOUT) — nunca
    uma exceção crua;
  - timeout e uma retentativa automática antes de desistir;
  - duração medida, para alimentar o painel de Provider Health;
  - um provider quebrado nunca derruba o restante do scan (é sempre
    isolado e reportado, conforme a seção 10/32 da especificação).

Isso não substitui os módulos existentes (dns_intel, whois_rdap, etc.) —
eles continuam sendo a lógica de coleta em si. Este módulo só envolve a
chamada a eles com a semântica de execução comum.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional

# Status possíveis de uma execução de provider.
STATUS_OK = "OK"
STATUS_NO_RESULT = "NO_RESULT"
STATUS_UNAVAILABLE = "UNAVAILABLE"
STATUS_FAILED = "FAILED"
STATUS_TIMEOUT = "TIMEOUT"


@dataclass
class ProviderResult:
    provider: str
    category: str
    status: str
    data: Any = None
    error: Optional[str] = None
    duration_ms: int = 0

    @property
    def ok(self) -> bool:
        return self.status in (STATUS_OK, STATUS_NO_RESULT)


def unavailable(provider: str, category: str, reason: str) -> ProviderResult:
    """Atalho para quando o chamador já sabe, ANTES de tentar, que o
    provider não pode rodar (ex.: sem chave de API configurada, alvo é IP
    e o provider só serve para domínio). Diferente de FAILED/TIMEOUT, que
    só acontecem depois de uma tentativa real."""
    return ProviderResult(provider=provider, category=category, status=STATUS_UNAVAILABLE, error=reason)


async def run_provider(
    provider: str,
    category: str,
    factory: Callable[[], Awaitable[Any]],
    timeout: float = 10.0,
    retries: int = 1,
    retry_delay: float = 0.6,
    treat_falsy_as_no_result: bool = False,
) -> ProviderResult:
    """Executa `factory()` (uma função que devolve uma corrotina nova a
    cada chamada — necessário porque uma corrotina não pode ser reusada
    entre tentativas) com timeout e até `retries` novas tentativas.

    Nunca propaga a exceção — sempre devolve um ProviderResult.
    """
    start = time.monotonic()
    last_error: Optional[str] = None
    status = STATUS_FAILED

    attempt = 0
    while attempt <= retries:
        attempt += 1
        try:
            data = await asyncio.wait_for(factory(), timeout=timeout)
            duration_ms = int((time.monotonic() - start) * 1000)
            if data is None or (treat_falsy_as_no_result and not data):
                return ProviderResult(provider, category, STATUS_NO_RESULT, data=data, duration_ms=duration_ms)
            return ProviderResult(provider, category, STATUS_OK, data=data, duration_ms=duration_ms)
        except asyncio.TimeoutError:
            last_error = f"timeout após {timeout:.0f}s"
            status = STATUS_TIMEOUT
        except Exception as exc:  # nunca deixa um provider derrubar o scan
            last_error = str(exc) or exc.__class__.__name__
            status = STATUS_FAILED

        if attempt <= retries:
            await asyncio.sleep(retry_delay)

    duration_ms = int((time.monotonic() - start) * 1000)
    return ProviderResult(provider, category, status, data=None, error=last_error, duration_ms=duration_ms)

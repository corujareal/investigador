"""
Descoberta de subdomínios usando fontes públicas.

Fonte primária: crt.sh (índice público de Certificate Transparency logs).
É uma fonte pública passiva — não envolve varredura ativa, brute-force de
DNS nem contorno de mecanismos anti-abuso.

Classificação LIVE/INACTIVE/UNKNOWN é feita por uma resolução DNS simples
(o que é padrão e não constitui exploração).
"""
from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import dataclass, field
from typing import List, Set

import httpx

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"

_VALID_LABEL = re.compile(r"^[a-zA-Z0-9*_.-]+$")


@dataclass
class SubdomainEntry:
    hostname: str
    status: str = "UNKNOWN"  # LIVE | INACTIVE | UNKNOWN
    source: str = "crt.sh (Certificate Transparency)"


@dataclass
class SubdomainResult:
    domain: str
    entries: List[SubdomainEntry] = field(default_factory=list)
    source_kind: str = "LIVE_PUBLIC_SOURCE"
    error: str | None = None


async def _fetch_crtsh(domain: str, timeout: float) -> Set[str]:
    names: Set[str] = set()
    url = CRTSH_URL.format(domain=domain)
    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            resp = await client.get(url, headers={"Accept": "application/json"})
        except httpx.HTTPError:
            return names
        if resp.status_code != 200:
            return names
        try:
            data = resp.json()
        except ValueError:
            return names
        for entry in data:
            value = entry.get("name_value", "")
            for line in value.split("\n"):
                line = line.strip().lower()
                if line and _VALID_LABEL.match(line) and domain in line and "*" not in line:
                    names.add(line)
    return names


def _check_live(hostname: str, timeout: float = 2.0) -> str:
    try:
        socket.setdefaulttimeout(timeout)
        socket.gethostbyname(hostname)
        return "LIVE"
    except socket.gaierror:
        return "INACTIVE"
    except Exception:
        return "UNKNOWN"


async def discover_subdomains(domain: str, timeout: float = 12.0, check_liveness: bool = True) -> SubdomainResult:
    result = SubdomainResult(domain=domain)
    try:
        names = await _fetch_crtsh(domain, timeout)
    except Exception as exc:
        result.error = f"Falha ao consultar fonte pública de subdomínios: {exc}"
        names = set()

    if not names:
        result.entries = []
        return result

    loop = asyncio.get_event_loop()
    sorted_names = sorted(names)
    if check_liveness:
        statuses = await asyncio.gather(
            *[loop.run_in_executor(None, _check_live, n) for n in sorted_names]
        )
    else:
        statuses = ["UNKNOWN"] * len(sorted_names)

    result.entries = [
        SubdomainEntry(hostname=n, status=s) for n, s in zip(sorted_names, statuses)
    ]
    return result

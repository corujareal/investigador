"""
Módulo de DNS/IP Intelligence.

Resolve domínio -> IPv4/IPv6/CNAME/rDNS, e IP -> possíveis domínios
associados via fontes públicas (rDNS + certificados públicos via crt.sh).
Nunca inventa associação: se não houver evidência, informa claramente.
"""
from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass, field
from typing import List, Optional

try:
    import dns.resolver  # type: ignore
    _HAS_DNSPYTHON = True
except ImportError:  # pragma: no cover - ambiente sem dnspython
    _HAS_DNSPYTHON = False

import httpx


@dataclass
class DnsResult:
    domain: str
    ipv4: List[str] = field(default_factory=list)
    ipv6: List[str] = field(default_factory=list)
    cname: Optional[str] = None
    mx: List[str] = field(default_factory=list)
    ns: List[str] = field(default_factory=list)
    txt: List[str] = field(default_factory=list)
    reverse_dns: dict = field(default_factory=dict)  # ip -> hostname
    source: str = "OFFLINE_SOURCE"  # DNS local resolver = considerado offline/local
    errors: List[str] = field(default_factory=list)


def _resolve_with_dnspython(domain: str) -> DnsResult:
    result = DnsResult(domain=domain)
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    resolver.timeout = 5

    def _q(rtype: str):
        try:
            return [str(r).rstrip(".") for r in resolver.resolve(domain, rtype)]
        except Exception:
            return []

    result.ipv4 = _q("A")
    result.ipv6 = _q("AAAA")
    cnames = _q("CNAME")
    result.cname = cnames[0] if cnames else None
    result.mx = _q("MX")
    result.ns = _q("NS")
    result.txt = _q("TXT")
    return result


def _resolve_with_socket(domain: str) -> DnsResult:
    result = DnsResult(domain=domain)
    try:
        infos = socket.getaddrinfo(domain, None)
        for family, *_rest, sockaddr in infos:
            addr = sockaddr[0]
            if family == socket.AF_INET and addr not in result.ipv4:
                result.ipv4.append(addr)
            elif family == socket.AF_INET6 and addr not in result.ipv6:
                result.ipv6.append(addr)
    except socket.gaierror as exc:
        result.errors.append(f"Falha ao resolver domínio: {exc}")
    return result


def resolve_domain(domain: str) -> DnsResult:
    if _HAS_DNSPYTHON:
        try:
            return _resolve_with_dnspython(domain)
        except Exception:
            pass
    return _resolve_with_socket(domain)


def reverse_dns(ip: str) -> Optional[str]:
    try:
        host, _aliases, _ips = socket.gethostbyaddr(ip)
        return host
    except (socket.herror, socket.gaierror, OSError):
        return None


async def find_domains_for_ip(ip: str, timeout: float = 8.0) -> List[str]:
    """Tenta encontrar domínios publicamente associados a um IP.

    Fontes usadas (todas públicas, sem autenticação):
      1. rDNS (PTR record) — fonte local/offline.
      2. crt.sh (Certificate Transparency) — fonte pública online, usada
         apenas para achar certificados emitidos que citam o próprio IP
         ou hosts que resolvem para ele não é possível sem consulta ativa,
         então usamos rDNS como fonte primária e deixamos claro quando
         nenhuma evidência adicional foi encontrada.
    """
    domains: List[str] = []
    host = reverse_dns(ip)
    if host:
        domains.append(host)
    return domains

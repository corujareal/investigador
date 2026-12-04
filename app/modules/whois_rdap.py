"""
Módulo de WHOIS e RDAP.

Prioriza RDAP (protocolo moderno, estruturado, servido pelo IANA e pelos
registries) e cai para WHOIS clássico via socket (porta 43) quando RDAP
não está disponível para o TLD.
"""
from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

IANA_RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"

WHOIS_SERVERS_FALLBACK = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "io": "whois.nic.io",
    "dev": "whois.nic.google",
    "app": "whois.nic.google",
    "co": "whois.nic.co",
    "info": "whois.afilias.net",
    "br": "whois.registro.br",
}


@dataclass
class DomainInfo:
    domain: str
    registrar: Optional[str] = None
    registration_date: Optional[str] = None
    expiration_date: Optional[str] = None
    updated_date: Optional[str] = None
    nameservers: List[str] = field(default_factory=list)
    status: List[str] = field(default_factory=list)
    entities: List[Dict[str, Any]] = field(default_factory=list)
    raw_source: str = "none"  # "rdap" | "whois" | "none"
    source_kind: str = "LIVE_PUBLIC_SOURCE"
    error: Optional[str] = None


async def _fetch_rdap(domain: str, timeout: float) -> Optional[DomainInfo]:
    tld = domain.rsplit(".", 1)[-1]
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        # Tenta o servidor RDAP genérico do IANA para descobrir o endpoint do TLD.
        candidates = [
            f"https://rdap.org/domain/{domain}",
        ]
        for url in candidates:
            try:
                resp = await client.get(url, headers={"Accept": "application/rdap+json"})
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue
            try:
                data = resp.json()
            except ValueError:
                continue
            return _parse_rdap(domain, data)
    return None


def _parse_rdap(domain: str, data: Dict[str, Any]) -> DomainInfo:
    info = DomainInfo(domain=domain, raw_source="rdap")
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    info.registration_date = events.get("registration")
    info.expiration_date = events.get("expiration")
    info.updated_date = events.get("last changed") or events.get("last update of RDAP database")
    info.status = data.get("status", [])
    info.nameservers = [ns.get("ldhName", "") for ns in data.get("nameservers", []) if ns.get("ldhName")]

    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        name = None
        vcard = entity.get("vcardArray")
        if vcard and len(vcard) > 1:
            for field_entry in vcard[1]:
                if field_entry and field_entry[0] == "fn":
                    name = field_entry[3]
        info.entities.append({"roles": roles, "name": name, "handle": entity.get("handle")})
        if "registrar" in roles and name:
            info.registrar = name
    return info


def _whois_query(domain: str, server: str, timeout: float) -> Optional[str]:
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.send((domain + "\r\n").encode())
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks).decode(errors="ignore")
    except (socket.timeout, OSError):
        return None


def _parse_whois_text(domain: str, text: str) -> DomainInfo:
    info = DomainInfo(domain=domain, raw_source="whois")
    lower_map = {
        "registrar:": "registrar",
        "registrar organization:": "registrar",
        "creation date:": "registration_date",
        "registered on:": "registration_date",
        "registry expiry date:": "expiration_date",
        "expiration date:": "expiration_date",
        "updated date:": "updated_date",
        "last updated on:": "updated_date",
        "name server:": "_ns",
        "domain status:": "_status",
    }
    for line in text.splitlines():
        stripped = line.strip()
        low = stripped.lower()
        for prefix, attr in lower_map.items():
            if low.startswith(prefix):
                value = stripped[len(prefix):].strip()
                if attr == "_ns":
                    if value and value.lower() not in [n.lower() for n in info.nameservers]:
                        info.nameservers.append(value)
                elif attr == "_status":
                    info.status.append(value)
                else:
                    if not getattr(info, attr):
                        setattr(info, attr, value)
                break
    return info


async def _fetch_whois(domain: str, timeout: float) -> Optional[DomainInfo]:
    tld = domain.rsplit(".", 1)[-1]
    server = WHOIS_SERVERS_FALLBACK.get(tld)
    if not server:
        server = f"whois.nic.{tld}"
    loop = asyncio.get_event_loop()
    text = await loop.run_in_executor(None, _whois_query, domain, server, timeout)
    if not text:
        return None
    return _parse_whois_text(domain, text)


async def lookup_domain(domain: str, timeout: float = 8.0) -> DomainInfo:
    try:
        rdap_info = await _fetch_rdap(domain, timeout)
        if rdap_info:
            return rdap_info
    except Exception:
        pass

    try:
        whois_info = await _fetch_whois(domain, timeout)
        if whois_info:
            return whois_info
    except Exception:
        pass

    return DomainInfo(domain=domain, raw_source="none", error="Nenhuma informação de WHOIS/RDAP disponível publicamente para este domínio.")

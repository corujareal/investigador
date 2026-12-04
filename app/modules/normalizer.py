"""
Normalização de alvos: recebe URL, domínio ou IP em qualquer formato e
devolve uma estrutura consistente para o resto do pipeline de OSINT.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


@dataclass
class NormalizedTarget:
    raw_input: str
    target_type: str  # "domain" | "ipv4" | "ipv6" | "invalid"
    protocol: Optional[str] = None
    domain: Optional[str] = None          # domínio raiz normalizado (ex.: site.com)
    subdomain: Optional[str] = None       # parte antes do domínio raiz, se houver
    full_host: Optional[str] = None       # host completo enviado (com subdomínio)
    path: Optional[str] = None
    port: Optional[int] = None
    params: dict = field(default_factory=dict)
    ip: Optional[str] = None
    error: Optional[str] = None


def _is_ip(value: str) -> Optional[str]:
    try:
        ip = ipaddress.ip_address(value)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        return None


def _split_domain(host: str) -> tuple[str, Optional[str]]:
    """Separa host completo em (domínio_raiz, subdomínio|None).

    Usa uma heurística de sufixo público simplificada (2 rótulos, com uma
    pequena lista de TLDs compostos comuns) — suficiente para uso local,
    sem depender de bibliotecas externas ou de rede.
    """
    parts = host.split(".")
    if len(parts) <= 2:
        return host, None

    compound_suffixes = {
        "co.uk", "org.uk", "gov.uk", "ac.uk", "com.br", "net.br", "org.br",
        "gov.br", "com.au", "net.au", "org.au", "co.jp", "com.mx", "com.ar",
    }
    last_two = ".".join(parts[-2:])
    if last_two in compound_suffixes and len(parts) > 2:
        root = ".".join(parts[-3:])
        sub = ".".join(parts[:-3]) or None
        return root, sub

    root = ".".join(parts[-2:])
    sub = ".".join(parts[:-2]) or None
    return root, sub


def normalize_target(raw: str) -> NormalizedTarget:
    raw = (raw or "").strip()
    if not raw:
        return NormalizedTarget(raw_input=raw, target_type="invalid", error="Entrada vazia.")

    ip_kind = _is_ip(raw)
    if ip_kind:
        return NormalizedTarget(
            raw_input=raw,
            target_type=ip_kind,
            ip=raw,
            domain=None,
        )

    candidate = raw
    if "://" not in candidate:
        candidate = f"//{candidate}" if candidate.startswith("//") else f"scheme://{candidate}"
        candidate = candidate.replace("scheme://", "http://") if "scheme://" in candidate else candidate

    try:
        parsed = urlsplit(candidate if "://" in candidate else f"http://{candidate}")
    except ValueError as exc:
        return NormalizedTarget(raw_input=raw, target_type="invalid", error=str(exc))

    host = parsed.hostname
    if not host:
        return NormalizedTarget(raw_input=raw, target_type="invalid", error="Não foi possível identificar um host.")

    host = host.lower().rstrip(".")
    if host.startswith("www."):
        host_no_www = host[4:]
    else:
        host_no_www = host

    ip_kind_host = _is_ip(host)
    if ip_kind_host:
        return NormalizedTarget(
            raw_input=raw,
            target_type=ip_kind_host,
            ip=host,
            protocol=parsed.scheme or None,
            path=parsed.path or None,
            port=parsed.port,
        )

    if host_no_www in _LOCAL_HOSTNAMES:
        # "localhost" nunca bate no regex de domínio (não tem ponto), mas
        # precisa virar um NormalizedTarget válido para que
        # is_dangerous_target() consiga barrar com a mensagem específica
        # ("isso é sua própria máquina") em vez de um "host inválido"
        # genérico que teria o mesmo efeito prático mas confundiria o motivo.
        return NormalizedTarget(
            raw_input=raw,
            target_type="domain",
            protocol=parsed.scheme or None,
            domain=host_no_www,
            subdomain=None,
            full_host=host_no_www,
            path=parsed.path or None,
            port=parsed.port,
        )

    if not _DOMAIN_RE.match(host_no_www):
        return NormalizedTarget(raw_input=raw, target_type="invalid", error=f"Host inválido: {host}")

    root, sub = _split_domain(host_no_www)
    params = {}
    if parsed.query:
        for pair in parsed.query.split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
            else:
                k, v = pair, ""
            params[k] = v

    return NormalizedTarget(
        raw_input=raw,
        target_type="domain",
        protocol=parsed.scheme or None,
        domain=root,
        subdomain=sub,
        full_host=host_no_www,
        path=parsed.path or None,
        port=parsed.port,
        params=params,
    )


_LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "broadcasthost"}


def is_dangerous_target(target: NormalizedTarget) -> Optional[str]:
    """Endurecimento leve contra apontar o Investigador para a própria
    rede/máquina do usuário (loopback, redes privadas RFC1918, link-local,
    e o endpoint de metadata de nuvem 169.254.169.254). Devolve uma
    mensagem explicando o motivo do bloqueio, ou None se o alvo é seguro
    para prosseguir.

    Isso não é uma defesa de SSRF no sentido clássico multi-tenant (o
    Investigador é local, mono-usuário — o próprio usuário escolhe o
    alvo), mas evita o cenário real de alguém escanear sem querer a
    própria máquina/rede (ex.: copiar e colar "127.0.0.1" ou um IP interno
    por engano) e receber "achados" sem sentido sobre o próprio ambiente.
    """
    if target.full_host and target.full_host.lower() in _LOCAL_HOSTNAMES:
        return "Esse alvo aponta para a própria máquina (localhost). O Investigador é feito para investigar superfícies públicas — não para escanear seu próprio computador."

    candidate_ip = target.ip
    if not candidate_ip and target.target_type == "domain" and target.domain in _LOCAL_HOSTNAMES:
        return "Esse alvo aponta para a própria máquina (localhost)."

    if candidate_ip:
        try:
            ip_obj = ipaddress.ip_address(candidate_ip)
        except ValueError:
            return None
        if ip_obj.is_loopback:
            return "Esse é um endereço de loopback (127.0.0.1 ou equivalente) — aponta para a própria máquina."
        if ip_obj.is_link_local:
            return "Esse é um endereço link-local (169.254.0.0/16 ou fe80::/10) — inclui o endpoint de metadata de provedores de nuvem (169.254.169.254). O Investigador não escaneia isso por padrão."
        if ip_obj.is_private:
            return "Esse é um endereço de rede privada (RFC 1918) — provavelmente parte da sua própria rede local, não uma superfície pública."
        if ip_obj.is_reserved or ip_obj.is_multicast:
            return "Esse endereço é reservado/multicast — não é um alvo de investigação de superfície pública válido."

    return None


def is_dangerous_ip(ip: str) -> Optional[str]:
    """Valida um IP JÁ RESOLVIDO (pós-DNS).

    Isso existe porque `is_dangerous_target` só consegue olhar o que o
    usuário digitou. Um domínio público perfeitamente válido pode resolver
    para um endereço interno — `localtest.me`, por exemplo, é um domínio
    real registrado que aponta para 127.0.0.1. Sem checar o IP depois da
    resolução, o fingerprinting acabaria fazendo requisição HTTP contra a
    própria máquina/rede do usuário achando que está investigando um alvo
    externo.
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if ip_obj.is_loopback:
        return f"O domínio resolve para um endereço de loopback ({ip}) — aponta para a própria máquina."
    if ip_obj.is_link_local:
        return f"O domínio resolve para um endereço link-local ({ip}) — inclui o endpoint de metadata de nuvem."
    if ip_obj.is_private:
        return f"O domínio resolve para um endereço de rede privada ({ip}) — provavelmente sua própria rede local."
    if ip_obj.is_reserved or ip_obj.is_multicast:
        return f"O domínio resolve para um endereço reservado/multicast ({ip})."
    return None


def any_resolved_ip_is_dangerous(ips: list) -> Optional[str]:
    """Se QUALQUER um dos IPs resolvidos for interno, bloqueia. Um domínio
    que resolve para vários IPs, sendo um deles interno, ainda é perigoso."""
    for ip in ips:
        reason = is_dangerous_ip(ip)
        if reason:
            return reason
    return None

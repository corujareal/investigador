"""
Technology Fingerprinting Engine.

Combina múltiplos sinais (headers HTTP, cookies, HTML, JavaScript, TLS)
para identificar tecnologias em uso, sempre com nível de confiança e
evidência explícita — nunca afirma "certeza absoluta" com um único sinal
fraco.
"""
from __future__ import annotations

import json
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from .. import config


@dataclass
class TechFinding:
    technology: str
    category: str
    confidence: int  # 0-100
    evidence: List[str] = field(default_factory=list)


@dataclass
class FingerprintResult:
    url: str
    status_code: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    findings: List[TechFinding] = field(default_factory=list)
    tls: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


def _load_signatures() -> List[Dict[str, Any]]:
    with open(config.TECH_SIGNATURES_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


# Pistas de hospedagem/CDN reveladas pelo próprio CNAME do domínio — úteis
# mesmo quando a requisição HTTP falha (ex.: site bloqueia User-Agent
# desconhecido), porque a resolução DNS não depende disso.
CNAME_HINTS: Dict[str, tuple[str, str]] = {
    "myshopify.com": ("Shopify", "ecommerce"),
    "github.io": ("GitHub Pages", "hosting_paas"),
    "githubusercontent.com": ("GitHub Pages", "hosting_paas"),
    "netlify.app": ("Netlify", "hosting_paas"),
    "vercel-dns.com": ("Vercel", "hosting_paas"),
    "webflow.io": ("Webflow", "cms"),
    "squarespace.com": ("Squarespace", "cms"),
    "wixdns.net": ("Wix", "cms"),
    "herokudns.com": ("Heroku", "hosting_paas"),
    "herokuapp.com": ("Heroku", "hosting_paas"),
    "fastly.net": ("Fastly", "cdn_proxy"),
    "cloudfront.net": ("Amazon CloudFront", "cdn_proxy"),
    "azurewebsites.net": ("Azure App Service", "hosting_paas"),
    "azurefd.net": ("Azure Front Door / CDN", "cdn_proxy"),
    "firebaseapp.com": ("Firebase Hosting", "hosting_paas"),
    "web.app": ("Firebase Hosting", "hosting_paas"),
    "surge.sh": ("Surge.sh", "hosting_paas"),
    "onrender.com": ("Render", "hosting_paas"),
    "railway.app": ("Railway", "hosting_paas"),
    "pantheonsite.io": ("Pantheon (Drupal/WordPress hosting)", "hosting_paas"),
    "wpengine.com": ("WP Engine (WordPress hosting)", "hosting_paas"),
}


def _get_tls_info(host: str, port: int = 443, timeout: float = 6.0) -> Optional[Dict[str, Any]]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return None
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                not_after = cert.get("notAfter")
                return {
                    "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                    "subject_cn": subject.get("commonName"),
                    "sans": sans,
                    "not_after": not_after,
                    "protocol": ssock.version(),
                }
    except (socket.timeout, socket.gaierror, ssl.SSLError, OSError, ConnectionRefusedError):
        return None


async def fingerprint(url: str, timeout: float = 10.0, cname: str = "") -> FingerprintResult:
    result = FingerprintResult(url=url)
    signatures = _load_signatures()

    headers_lower: Dict[str, str] = {}
    cookie_names_lower: set = set()
    html = ""
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=True) as client:
            resp = await client.get(url, headers={"User-Agent": config.load_settings()["user_agent"]})
            result.status_code = resp.status_code
            result.headers = dict(resp.headers)
            headers_lower = {k.lower(): v.lower() for k, v in resp.headers.items()}
            cookie_names_lower = {name.lower() for name in resp.cookies.keys()}
            html = resp.text[:400_000] if resp.text else ""
    except httpx.HTTPError as exc:
        result.error = f"Falha ao acessar o alvo via HTTP(S): {exc}"

    html_lower = html.lower()
    meta_generator_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html_lower)
    meta_generator = meta_generator_match.group(1) if meta_generator_match else ""

    for sig in signatures:
        evidence: List[str] = []
        score = 0

        header_rules = sig.get("header", {})
        for header_name, expected in header_rules.items():
            actual = headers_lower.get(header_name)
            if actual is None:
                continue
            if expected == "*" or expected in actual:
                evidence.append(f"HTTP header: {header_name}")
                score += sig.get("weight", 40)

        for needle in sig.get("html", []):
            if needle.lower() in html_lower:
                evidence.append(f"HTML/JS pattern: {needle}")
                score += sig.get("weight", 40) * 0.6

        if sig.get("meta_generator") and sig["meta_generator"] in meta_generator:
            evidence.append("meta generator tag")
            score += sig.get("weight", 40) * 0.8

        for cookie_name in sig.get("cookie", []):
            if cookie_name.lower() in cookie_names_lower:
                evidence.append(f"Cookie: {cookie_name}")
                score += sig.get("weight", 40) * 0.7

        if evidence:
            confidence = min(99, int(score))
            result.findings.append(TechFinding(
                technology=sig["name"],
                category=sig["category"],
                confidence=confidence,
                evidence=evidence,
            ))

    if cname:
        cname_lower = cname.lower()
        for suffix, (tech_name, category) in CNAME_HINTS.items():
            if suffix in cname_lower:
                result.findings.append(TechFinding(
                    technology=tech_name,
                    category=category,
                    confidence=95,
                    evidence=[f"DNS CNAME aponta para {cname}"],
                ))

    # TLS — sempre que houver host resolúvel via https
    try:
        host = httpx.URL(url).host
        if host:
            tls = _get_tls_info(host)
            if tls:
                result.tls = tls
                if tls.get("issuer"):
                    result.findings.append(TechFinding(
                        technology=f"TLS emitido por {tls['issuer']}",
                        category="tls",
                        confidence=90,
                        evidence=["Certificado TLS apresentado pelo servidor"],
                    ))
    except Exception:
        pass

    result.findings.sort(key=lambda f: f.confidence, reverse=True)
    return result

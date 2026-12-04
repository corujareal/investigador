"""
Provedores de busca para VERIFICAÇÃO dos dorks — ou seja, para responder
"essa consulta realmente retorna algo publicamente indexado?" e "quantos
resultados aparecem?".

Provedor padrão: DuckDuckGo HTML (`html.duckduckgo.com/html/`) — a mesma
página de resultados que você abriria manualmente no navegador, sem
JavaScript, sem necessidade de conta, chave de API ou qualquer cadastro.

IMPORTANTE — validação de domínio: todo dork do Investigador começa com
`site:{DOMAIN}`, mas nem todo buscador respeita esse operador à risca o
tempo todo (o HTML "lite" do DuckDuckGo, em especial, às vezes devolve
resultados genéricos — de outros domínios — quando não acha nada exato
para a consulta completa). Contar qualquer link que aparece na página,
sem checar a que domínio ele pertence de verdade, gera falso positivo
sistemático (ex.: "site:youtube.com filetype:tar" "encontrando" resultados
que não são nem do YouTube). Por isso, sempre que dá para extrair os links
retornados, o Investigador filtra por hostname antes de contar — só conta
como resultado um link cujo host seja o domínio pesquisado (ou subdomínio
dele).

O que o Investigador NUNCA faz, em nenhum provedor:
  - resolver CAPTCHA;
  - girar proxies/IPs para escapar de bloqueio;
  - falsificar identidade além de um User-Agent de navegador comum;
  - ignorar um bloqueio e continuar insistindo — se o buscador começa a
    bloquear repetidamente, o scan para sozinho (ver `run_dork_scan` em
    dork_engine.py) em vez de martelar o serviço.

Para quem faz milhares de consultas com frequência e quer uma contagem mais
precisa e estável, existem alternativas pagas com API oficial:

  - Google Programmable Search (Custom Search JSON API): fechada para novos
    cadastros desde 2026 e será desligada em 01/01/2027 — só serve se você
    já tinha uma conta de antes disso.
  - Bing Web Search API: a Microsoft aposentou essa API completamente em
    11/08/2025. Não é mais possível criar chave nova, mesmo pagando.
  - Serper.dev: proxy pago para resultados reais do Google. Ainda aceita
    cadastro novo hoje, sem cartão de crédito, com um lote de consultas
    gratuitas na criação da conta (consulte serper.dev para o valor atual).
  - SearXNG: meta-buscador open source. Auto-hospedado é grátis e
    ilimitado. Requer `formats: [html, json]` habilitado em settings.yml —
    sem isso, toda consulta retorna HTTP 403 (o instalador do Investigador
    já cuida disso automaticamente quando o Docker está disponível).

Nenhuma dessas é obrigatória — o Modo Manual (ver routers/manual.py) cobre
o mesmo caso de uso sem depender de nenhuma API.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

import httpx


@dataclass
class VerificationResult:
    checked: bool
    result_count: int = 0
    blocked: bool = False
    error: Optional[str] = None


GOOGLE_SEARCH_URL = "https://www.googleapis.com/customsearch/v1"
BING_SEARCH_URL = "https://api.bing.microsoft.com/v7.0/search"
SERPER_SEARCH_URL = "https://google.serper.dev/search"
DDG_HTML_URL = "https://html.duckduckgo.com/html/"

# User-Agent de navegador comum — apenas para se identificar como um
# cliente HTTP normal, igual a qualquer navegador faria. Não é usado para
# evadir bloqueios, apenas para evitar respostas diferentes destinadas a
# clientes sem User-Agent (o que muitos servidores tratam como erro/bot
# genérico, independente de más intenções).
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0 Safari/537.36"
)

_DDG_RESULT_ANCHOR_RE = re.compile(r'<a\s+[^>]*class="[^"]*\bresult__a\b[^"]*"[^>]*>', re.IGNORECASE)
_HREF_ATTR_RE = re.compile(r'href="([^"]+)"', re.IGNORECASE)
_DDG_BLOCK_MARKERS = (
    "unusual traffic",
    "detected unusual",
    "captcha",
    "are you a robot",
)
# Sinais de que o DuckDuckGo NÃO achou nada para a consulta literal e está
# mostrando algo diferente (busca reformulada, sugestão de grafia, etc.) —
# quando aparecem, o resultado correto é 0, mesmo que a página ainda liste
# links de outra coisa.
_DDG_NO_EXACT_MATCH_MARKERS = (
    "no results found",
    "did not match any documents",
    "including results for",
    "showing results for",
    "search instead for",
)


def _hostname_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _extract_ddg_hrefs(html: str) -> List[str]:
    """Extrai os hrefs dos resultados orgânicos do DuckDuckGo. Não assume
    uma ordem fixa de atributos na tag <a> (class antes ou depois de href
    são ambos válidos em HTML — assumir uma ordem fixa é um jeito fácil de
    a extração falhar silenciosamente e devolver 0 resultados errado)."""
    hrefs = []
    for tag_match in _DDG_RESULT_ANCHOR_RE.finditer(html):
        href_match = _HREF_ATTR_RE.search(tag_match.group(0))
        if href_match:
            hrefs.append(href_match.group(1))
    return hrefs


def _extract_filetype_from_query(query: str) -> str:
    match = re.search(r"filetype:([a-zA-Z0-9.]+)", query, re.IGNORECASE)
    return match.group(1).lower().lstrip(".") if match else ""


def _url_matches_filetype(url: str, filetype: str) -> bool:
    if not filetype:
        return True
    path = urlparse(url).path.lower()
    last_segment = path.rsplit("/", 1)[-1]
    if "." not in last_segment:
        # Sem extensão nenhuma na URL — pode ser um link de download dinâmico
        # que ainda assim serve o tipo certo. Não temos como refutar isso
        # com segurança, então não rejeita (evita criar falso negativo).
        return True
    return path.endswith("." + filetype)


def _hostname_matches_domain(hostname: str, domain: str) -> bool:
    hostname = hostname.lower()
    if hostname.startswith("www."):
        hostname = hostname[4:]
    domain = domain.lower()
    if domain.startswith("www."):
        domain = domain[4:]
    if not hostname or not domain:
        return False
    return hostname == domain or hostname.endswith("." + domain)


def _resolve_ddg_redirect(href: str) -> str:
    """O HTML do DuckDuckGo embrulha os links de saída em algo como
    `//duckduckgo.com/l/?uddg=<url-real-codificada>&rut=...` — extrai a
    URL real de dentro disso quando aplicável."""
    if "uddg=" not in href:
        return href
    try:
        full = href if href.startswith("http") else f"https:{href}"
        qs = parse_qs(urlparse(full).query)
        if "uddg" in qs and qs["uddg"]:
            return unquote(qs["uddg"][0])
    except (ValueError, IndexError):
        pass
    return href


def _url_matches(url: str, expected_domain: str, expected_filetype: str = "") -> bool:
    if expected_domain and not _hostname_matches_domain(_hostname_of(url), expected_domain):
        return False
    if expected_filetype and not _url_matches_filetype(url, expected_filetype):
        return False
    return True


def _count_matching_hrefs(hrefs: List[str], expected_domain: str, expected_filetype: str = "") -> int:
    count = 0
    for href in hrefs:
        resolved = _resolve_ddg_redirect(href)
        if _url_matches(resolved, expected_domain, expected_filetype):
            count += 1
    return count


def build_search_url(query: str, provider: str = "duckduckgo", searxng_url: str = "") -> str:
    """Monta a URL que o usuário pode abrir manualmente em uma nova aba —
    sempre a mesma engine usada para verificar, para o que aparece na tela
    bater com o que a contagem informou."""
    if provider in ("google_cse", "serper"):
        return f"https://www.google.com/search?q={quote_plus(query)}"
    if provider == "searxng" and searxng_url:
        return f"{searxng_url.rstrip('/')}/search?q={quote_plus(query)}"
    return f"{DDG_HTML_URL}?q={quote_plus(query)}"


ENGINE_LINK_BUILDERS = {
    "duckduckgo": lambda q: f"{DDG_HTML_URL}?q={quote_plus(q)}",
    "google": lambda q: f"https://www.google.com/search?q={quote_plus(q)}",
    "bing": lambda q: f"https://www.bing.com/search?q={quote_plus(q)}",
    "startpage": lambda q: f"https://www.startpage.com/sp/search?query={quote_plus(q)}",
    "yandex": lambda q: f"https://yandex.com/search/?text={quote_plus(q)}",
}


def build_all_engine_links(query: str) -> Dict[str, str]:
    """Gera links prontos da mesma consulta em vários motores de busca
    públicos — para o usuário escolher em qual quer abrir, sem que isso
    tenha qualquer relação com o motor usado na verificação automática."""
    return {name: builder(query) for name, builder in ENGINE_LINK_BUILDERS.items()}


def _extract_domain_from_query(query: str) -> str:
    """Todo dork do Investigador tem `site:{DOMAIN}` no template — extrai
    o domínio de volta da consulta já renderizada, para poder validar os
    resultados sem precisar mudar a assinatura de verify_query em todo
    lugar que já a chama."""
    match = re.search(r"site:([a-zA-Z0-9.\-]+)", query)
    return match.group(1) if match else ""


async def _verify_duckduckgo(query: str, timeout: float, expected_domain: str) -> VerificationResult:
    params = {"q": query, "kl": "us-en"}
    headers = {
        "User-Agent": BROWSER_USER_AGENT,
        "Accept-Language": "en-US,en;q=0.9,pt-BR;q=0.8",
    }
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(DDG_HTML_URL, params=params, headers=headers)
    except httpx.HTTPError as exc:
        return VerificationResult(checked=False, error=f"Falha de rede ao consultar DuckDuckGo: {exc}")

    if resp.status_code in (429, 403):
        return VerificationResult(checked=False, blocked=True, error=f"DuckDuckGo retornou HTTP {resp.status_code} (possível limitação/bloqueio de tráfego automatizado).")
    if resp.status_code != 200:
        return VerificationResult(checked=False, error=f"DuckDuckGo retornou HTTP {resp.status_code}.")

    body_lower = resp.text.lower()
    if any(marker in body_lower for marker in _DDG_BLOCK_MARKERS):
        return VerificationResult(checked=False, blocked=True, error="DuckDuckGo sinalizou tráfego incomum (possível limitação temporária).")

    # Se o DuckDuckGo sinaliza que reformulou a busca ou não achou nada
    # exato, o resultado correto é 0 — mesmo que a página ainda mostre
    # links de outra coisa (busca ampliada, sugestão, etc.).
    if any(marker in body_lower for marker in _DDG_NO_EXACT_MATCH_MARKERS):
        return VerificationResult(checked=True, result_count=0)

    hrefs = _extract_ddg_hrefs(resp.text)
    expected_filetype = _extract_filetype_from_query(query)
    count = _count_matching_hrefs(hrefs, expected_domain, expected_filetype)
    return VerificationResult(checked=True, result_count=count)


async def verify_query(query: str, settings: dict, timeout: float = 8.0, expected_domain: str = "") -> VerificationResult:
    provider = settings.get("search_provider", "duckduckgo")
    if not expected_domain:
        expected_domain = _extract_domain_from_query(query)
    expected_filetype = _extract_filetype_from_query(query)

    if provider == "none":
        return VerificationResult(checked=False, error="Verificação desativada nas Configurações — apenas o link foi gerado.")

    if provider == "duckduckgo":
        return await _verify_duckduckgo(query, timeout, expected_domain)

    if provider == "google_cse":
        api_key = settings.get("google_cse_api_key")
        cx = settings.get("google_cse_cx")
        if not api_key or not cx:
            return VerificationResult(checked=False, error="Google CSE não configurado (API key / CX ausente).")
        params = {"key": api_key, "cx": cx, "q": query, "num": 10}
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.get(GOOGLE_SEARCH_URL, params=params)
            if resp.status_code == 429:
                return VerificationResult(checked=False, blocked=True, error="Google CSE retornou 429 (cota/limite de taxa).")
            if resp.status_code != 200:
                return VerificationResult(checked=False, error=f"Google CSE retornou HTTP {resp.status_code}.")
            data = resp.json()
            items = data.get("items", [])
            if items:
                count = sum(1 for it in items if _url_matches(it.get("link", ""), expected_domain, expected_filetype))
            else:
                count = 0
            return VerificationResult(checked=True, result_count=count)
        except httpx.HTTPError as exc:
            return VerificationResult(checked=False, error=f"Falha ao consultar Google CSE: {exc}")

    if provider == "bing":
        api_key = settings.get("bing_api_key")
        if not api_key:
            return VerificationResult(checked=False, error="Bing Search API não configurada (API key ausente). Aviso: a Microsoft aposentou essa API em ago/2025 — não é mais possível criar chave nova.")
        headers = {"Ocp-Apim-Subscription-Key": api_key}
        params = {"q": query, "count": 10}
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.get(BING_SEARCH_URL, params=params, headers=headers)
            if resp.status_code == 429:
                return VerificationResult(checked=False, blocked=True, error="Bing API retornou 429 (cota/limite de taxa).")
            if resp.status_code != 200:
                return VerificationResult(checked=False, error=f"Bing API retornou HTTP {resp.status_code} (a API foi aposentada pela Microsoft em ago/2025 — chaves antigas podem não funcionar mais).")
            data = resp.json()
            pages = data.get("webPages", {}).get("value", [])
            if pages:
                count = sum(1 for p in pages if _url_matches(p.get("url", ""), expected_domain, expected_filetype))
            else:
                count = 0
            return VerificationResult(checked=True, result_count=count)
        except httpx.HTTPError as exc:
            return VerificationResult(checked=False, error=f"Falha ao consultar Bing API: {exc}")

    if provider == "serper":
        api_key = settings.get("serper_api_key")
        if not api_key:
            return VerificationResult(checked=False, error="Serper.dev não configurado (API key ausente). Crie uma conta grátis em serper.dev.")
        headers = {"X-API-KEY": api_key, "Content-Type": "application/json"}
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(SERPER_SEARCH_URL, json={"q": query}, headers=headers)
            if resp.status_code == 429:
                return VerificationResult(checked=False, blocked=True, error="Serper.dev retornou 429 (créditos esgotados ou limite de taxa).")
            if resp.status_code == 403:
                return VerificationResult(checked=False, error="Serper.dev retornou 403 — verifique se a API key está correta.")
            if resp.status_code != 200:
                return VerificationResult(checked=False, error=f"Serper.dev retornou HTTP {resp.status_code}.")
            data = resp.json()
            organic = data.get("organic", [])
            count = sum(1 for r in organic if _url_matches(r.get("link", ""), expected_domain, expected_filetype))
            return VerificationResult(checked=True, result_count=count)
        except httpx.HTTPError as exc:
            return VerificationResult(checked=False, error=f"Falha ao consultar Serper.dev: {exc}")

    if provider == "searxng":
        instance_url = (settings.get("searxng_url") or "").rstrip("/")
        if not instance_url:
            return VerificationResult(checked=False, error="Nenhuma instância SearXNG configurada. Aponte para a sua (ex.: http://127.0.0.1:8080) em Configurações.")
        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
                resp = await client.get(
                    f"{instance_url}/search",
                    params={"q": query, "format": "json"},
                    headers={"User-Agent": BROWSER_USER_AGENT},
                )
            if resp.status_code == 429:
                return VerificationResult(checked=False, blocked=True, error="A instância SearXNG retornou 429 (limite de taxa dela própria ou de um motor que ela consulta).")
            if resp.status_code == 403:
                # Isso quase sempre significa "formats: [json]" não está
                # habilitado no settings.yml da instância — não é um bloqueio
                # passageiro, então marca como `blocked` para o circuit
                # breaker parar rápido em vez de gastar a próxima hora
                # tentando 5 mil vezes uma coisa que nunca vai funcionar.
                return VerificationResult(
                    checked=False, blocked=True,
                    error="A instância SearXNG recusou (403) — o formato JSON provavelmente está desativado. "
                          "Habilite 'formats: [html, json]' em settings.yml da instância e reinicie o container "
                          "(o instalador faz isso automaticamente quando roda via Docker).",
                )
            if resp.status_code != 200:
                return VerificationResult(checked=False, error=f"Instância SearXNG retornou HTTP {resp.status_code}.")
            try:
                data = resp.json()
            except ValueError:
                return VerificationResult(checked=False, error="A instância SearXNG não devolveu JSON — confira se format=json está habilitado em settings.yml (search.formats).")
            results = data.get("results", [])
            count = sum(1 for r in results if _url_matches(r.get("url", ""), expected_domain, expected_filetype))
            return VerificationResult(checked=True, result_count=count)
        except httpx.HTTPError as exc:
            return VerificationResult(checked=False, error=f"Falha ao consultar a instância SearXNG: {exc}")

    return VerificationResult(checked=False, error=f"Provedor desconhecido: {provider}")

"""
Person OSINT — aba separada do fluxo de website OSINT.

Gera consultas e links para fontes públicas a partir de dados fornecidos
pelo próprio usuário (nome, username, e-mail, organização). Não acessa
contas privadas, não tenta autenticar em nenhum serviço e não usa
credenciais de terceiros. Apenas monta URLs de busca/consulta pública.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import quote_plus

SOCIAL_PLATFORMS = [
    "twitter.com", "x.com", "linkedin.com/in", "instagram.com", "facebook.com",
    "github.com", "gitlab.com", "reddit.com/user", "medium.com", "youtube.com",
    "tiktok.com/@", "mastodon.social", "keybase.io",
]

PUBLIC_DOCUMENT_SITES = ["scribd.com", "slideshare.net", "academia.edu", "researchgate.net"]
REPOSITORY_SITES = ["github.com", "gitlab.com", "bitbucket.org", "npmjs.com/~", "pypi.org/user"]
MENTION_PASTE_SITES = ["pastebin.com", "justpaste.it", "rentry.co"]


@dataclass
class PersonQuery:
    group: str  # IDENTITY | SOCIAL | PUBLIC_PROFILES | PUBLIC_DOCUMENTS | PUBLIC_REPOSITORIES | PUBLIC_MENTIONS | DOMAIN_ASSOCIATIONS
    label: str
    query: str
    url: str


def _google(query: str) -> str:
    return f"https://www.google.com/search?q={quote_plus(query)}"


def build_person_queries(
    name: Optional[str] = None,
    username: Optional[str] = None,
    email: Optional[str] = None,
    organization: Optional[str] = None,
    domain: Optional[str] = None,
) -> Dict[str, List[PersonQuery]]:
    groups: Dict[str, List[PersonQuery]] = {
        "IDENTITY": [], "SOCIAL": [], "PUBLIC_PROFILES": [],
        "PUBLIC_DOCUMENTS": [], "PUBLIC_REPOSITORIES": [],
        "PUBLIC_MENTIONS": [], "DOMAIN_ASSOCIATIONS": [],
    }

    if name:
        q = f'"{name}"'
        if organization:
            q_org = f'"{name}" "{organization}"'
            groups["IDENTITY"].append(PersonQuery("IDENTITY", f'Nome + organização', q_org, _google(q_org)))
        groups["IDENTITY"].append(PersonQuery("IDENTITY", "Nome completo (busca geral)", q, _google(q)))
        for site in PUBLIC_DOCUMENT_SITES:
            query = f'site:{site} "{name}"'
            groups["PUBLIC_DOCUMENTS"].append(PersonQuery("PUBLIC_DOCUMENTS", f"{site}", query, _google(query)))
        for site in MENTION_PASTE_SITES:
            query = f'site:{site} "{name}"'
            groups["PUBLIC_MENTIONS"].append(PersonQuery("PUBLIC_MENTIONS", f"{site}", query, _google(query)))

    if username:
        for platform in SOCIAL_PLATFORMS:
            query = f'site:{platform} "{username}"'
            groups["SOCIAL"].append(PersonQuery("SOCIAL", platform, query, _google(query)))
        for site in REPOSITORY_SITES:
            query = f'site:{site} "{username}"'
            groups["PUBLIC_REPOSITORIES"].append(PersonQuery("PUBLIC_REPOSITORIES", site, query, _google(query)))
        groups["PUBLIC_PROFILES"].append(PersonQuery(
            "PUBLIC_PROFILES", "Busca ampla por username", f'"{username}"', _google(f'"{username}"')
        ))

    if email:
        query = f'"{email}"'
        groups["IDENTITY"].append(PersonQuery("IDENTITY", "E-mail (busca geral)", query, _google(query)))
        for site in MENTION_PASTE_SITES + ["github.com"]:
            q2 = f'site:{site} "{email}"'
            groups["PUBLIC_MENTIONS"].append(PersonQuery("PUBLIC_MENTIONS", site, q2, _google(q2)))

    if organization:
        query = f'"{organization}" site:linkedin.com/in'
        groups["PUBLIC_PROFILES"].append(PersonQuery("PUBLIC_PROFILES", "Colaboradores no LinkedIn", query, _google(query)))

    if domain and (name or username or email):
        subject = name or username or email
        query = f'site:{domain} "{subject}"'
        groups["DOMAIN_ASSOCIATIONS"].append(PersonQuery(
            "DOMAIN_ASSOCIATIONS", f"Menções em {domain}", query, _google(query)
        ))

    return groups

"""
Correlation Engine.

A especificação pede para o Investigador RELACIONAR descobertas, não só
listá-las separadamente. Dado o modelo de dados atual (sem mapeamento
fino de "qual subdomínio resolve para qual IP", por exemplo), a
correlação mais honesta e genuinamente implementável hoje é:

  tecnologia detectada  +  achado de dork cuja consulta/categoria é
  consistente com aquela tecnologia  =  correlação real, com evidência

Exemplo: se o fingerprinting detectou WordPress E um dork achou
"wp-config.php" indexado, isso não são dois achados soltos — são a MESMA
história (o site roda WordPress, e há indício de arquivo de configuração
do WordPress exposto). Isso é diferente de simplesmente listar os dois
separadamente sem conectar.

Isto NÃO tenta ser um grafo de correlação genérico — é deliberadamente
específico e documentado, para não prometer mais do que o dado permite.
"""
from __future__ import annotations

from typing import Any, Dict, List

# Palavras-chave (em minúsculas) que aparecem na query/categoria/descrição
# de um dork e que indicam relação com a tecnologia nomeada. Não precisa
# ser exaustivo — cada entrada aqui é uma correlação real conhecida, não
# uma tentativa de cobrir 100% dos casos.
TECHNOLOGY_DORK_KEYWORDS: Dict[str, List[str]] = {
    "WordPress": ["wp-config", "wp-content", "wp-admin", "wp-json", "xmlrpc.php", "wordpress"],
    "Drupal": ["drupal", "sites/default"],
    "Joomla": ["joomla", "components/com_"],
    "Laravel": [".env", "laravel"],
    "Django": ["django", "settings.py"],
    "PHP": [".php", "phpinfo", "php.ini"],
    "MySQL": ["mysql", ".my.cnf", "mysqldump"],
    "PostgreSQL": ["postgres", ".pgpass"],
    "Docker": ["docker-compose", "dockerfile", ".dockerignore"],
    "Kubernetes": ["kubeconfig", "kubernetes", "kind: secret"],
    "Jenkins": ["jenkins"],
    "Elasticsearch": ["elasticsearch", "_cat/indices", "kibana"],
    "GitLab": ["gitlab", ".gitlab-ci"],
    "Nginx": ["nginx.conf"],
    "Apache": ["httpd.conf", ".htaccess", ".htpasswd"],
    "ASP.NET": ["web.config"],
    "Grafana": ["grafana"],
    "MinIO": ["minio"],
    "Redis": ["redis"],
    "MongoDB": ["mongodb", "mongo"],
}


def correlate(technologies: List[Dict[str, Any]], dork_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Cruza tecnologias detectadas com achados de dork relacionados.

    `technologies`: lista de findings do techfingerprint (cada um com
    `technology`, `category`, `confidence`).
    `dork_results`: lista de linhas de dork_results (com `query`,
    `category`, `result_count`, `severity`).

    Devolve uma lista de correlações, cada uma com a tecnologia, o(s)
    achado(s) relacionado(s) e por que foram considerados relacionados.
    """
    correlations: List[Dict[str, Any]] = []

    tech_names = {t["technology"] for t in technologies}
    findings_with_results = [d for d in dork_results if d.get("result_count", 0) > 0]

    for tech_name in tech_names:
        keywords = None
        for known_tech, kws in TECHNOLOGY_DORK_KEYWORDS.items():
            if known_tech.lower() in tech_name.lower():
                keywords = kws
                break
        if not keywords:
            continue

        related_findings = []
        for finding in findings_with_results:
            haystack = f"{finding.get('query', '')} {finding.get('category', '')}".lower()
            matched_keyword = next((kw for kw in keywords if kw in haystack), None)
            if matched_keyword:
                related_findings.append({
                    "dork_id": finding.get("dork_id"),
                    "query": finding.get("query"),
                    "severity": finding.get("severity"),
                    "result_count": finding.get("result_count"),
                    "matched_keyword": matched_keyword,
                })

        if related_findings:
            tech_confidence = next((t["confidence"] for t in technologies if t["technology"] == tech_name), 50)
            correlations.append({
                "technology": tech_name,
                "technology_confidence": tech_confidence,
                "related_findings": related_findings,
                "narrative": (
                    f"{tech_name} foi detectado (confiança {tech_confidence}%) e há "
                    f"{len(related_findings)} achado(s) de dork consistente(s) com essa tecnologia — "
                    f"isso reforça que a exposição encontrada é relevante para este alvo específico, "
                    f"não uma coincidência genérica."
                ),
            })

    # Achados de alta severidade sem nenhuma tecnologia correlacionada
    # também são informação útil — sinaliza que a evidência é "solta"
    # (ainda válida, só sem contexto adicional de tecnologia).
    correlations.sort(key=lambda c: len(c["related_findings"]), reverse=True)
    return correlations

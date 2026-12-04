#!/usr/bin/env python3
"""
Gera a base de dados de dorks do Investigador.

Roda uma única vez (ou sempre que quiser atualizar a base) e grava os
arquivos JSON em app/data/dorks/<categoria>.json. Cada dork tem metadados
completos: id, categoria, nome, template, descrição, severidade, tags,
tipo, fonte e ativo/inativo — conforme especificado no projeto.

Uso:
    python3 generate_dorks.py
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, Iterable, List

OUTPUT_DIR = Path(__file__).resolve().parent.parent / "data" / "dorks"

# ----------------------------------------------------------------------------
# Vocabulário reutilizado nas combinações
# ----------------------------------------------------------------------------

FILE_EXTENSIONS_DOCS = ["pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "csv", "txt", "rtf", "odt", "ods"]
FILE_EXTENSIONS_DATA = ["xml", "json", "sql", "log", "yaml", "yml", "ini", "conf", "cfg", "env"]
FILE_EXTENSIONS_ARCHIVE = ["zip", "rar", "7z", "tar", "tar.gz", "bak", "backup", "old", "swp", "gz", "tgz", "orig", "save", "dist"]
FILE_EXTENSIONS_KEYS = ["pem", "key", "ppk", "p12", "pfx", "crt", "asc", "der", "csr", "jks"]

SENSITIVE_KEYWORDS = [
    "confidential", "internal use only", "do not distribute", "not for distribution",
    "private", "restricted", "proprietary", "draft", "internal", "confidencial",
    "uso interno", "não distribuir", "backup", "database dump", "employee list",
    "salary", "payroll", "budget", "contract", "invoice", "financial report",
    "credentials", "password list", "api key", "secret key", "access token",
    "admin panel", "test environment", "staging environment", "legacy system",
    "not for public release", "internal memo", "internal only", "strictly confidential",
    "personal data", "sensitive information", "customer list", "vendor agreement",
    "nda", "non-disclosure", "org chart", "board meeting", "audit report",
    "penetration test report", "security assessment", "incident report",
    "network diagram", "architecture diagram", "source code", "master password",
    "root password", "default password", "temporary password",
]

DIRECTORY_KEYWORDS = [
    "backup", "old", "admin", "config", "database", "private", "uploads",
    "logs", "tmp", "temp", "archive", "dump", "export", "files", "docs",
    "images", "install", "setup", "test", "dev", "staging", ".git", ".svn",
    ".well-known", "wp-content/uploads", "storage", "data", "secrets",
]

CONFIG_KEYWORDS = [
    "database", "db_password", "smtp", "aws_secret", "aws_access_key",
    "secret_key", "api_key", "app_secret", "docker-compose", "environment",
    "settings", "credentials", "connection string", "private key",
]

TECH_ENDPOINTS = [
    ("wp-login.php", "Painel de login do WordPress"),
    ("wp-admin", "Área administrativa do WordPress"),
    ("wp-json", "REST API do WordPress"),
    ("xmlrpc.php", "Endpoint XML-RPC do WordPress"),
    ("phpmyadmin", "Painel phpMyAdmin"),
    ("adminer.php", "Ferramenta Adminer de administração de banco"),
    ("server-status", "Página de status do Apache (mod_status)"),
    ("actuator", "Endpoint Spring Boot Actuator"),
    ("swagger-ui", "Documentação de API via Swagger UI"),
    ("graphql", "Endpoint GraphQL"),
    ("debug/vars", "Endpoint de debug (expvar/Go)"),
    ("metrics", "Endpoint de métricas (ex.: Prometheus)"),
    (".git/HEAD", "Repositório Git exposto"),
    (".env", "Arquivo de variáveis de ambiente exposto"),
    ("config.json", "Arquivo de configuração exposto"),
    ("manifest.json", "Manifesto de aplicação web exposto"),
    (".htpasswd", "Arquivo de autenticação básica exposto"),
    ("id_rsa", "Chave privada SSH potencialmente exposta"),
    ("credentials.json", "Arquivo de credenciais exposto"),
    ("docker-compose.yml", "Arquivo docker-compose exposto"),
    ("grafana/login", "Painel Grafana"),
    ("kibana", "Painel Kibana"),
    ("_cat/indices", "API administrativa do Elasticsearch exposta"),
    ("jenkins/login", "Painel Jenkins"),
    ("zabbix", "Painel Zabbix"),
    ("nagios", "Painel Nagios"),
    ("rabbitmq", "Painel de gerência do RabbitMQ"),
    ("portainer", "Painel Portainer (gestão de containers)"),
    ("consul/ui", "UI do HashiCorp Consul"),
    ("vault/ui", "UI do HashiCorp Vault"),
    ("airflow/login", "Painel Apache Airflow"),
    ("superset/login", "Painel Apache Superset"),
    ("metabase", "Painel Metabase"),
    ("nextcloud/login", "Painel Nextcloud"),
    ("rocket.chat/admin", "Painel administrativo do Rocket.Chat"),
    ("traefik", "Dashboard do Traefik"),
    ("pgadmin4", "Painel pgAdmin"),
    ("minio/login", "Console MinIO (S3-compatible)"),
]

PASTE_SITES = [
    "pastebin.com", "paste.ee", "ghostbin.com", "controlc.com", "justpaste.it",
    "rentry.co", "paste2.org", "hastebin.com", "dpaste.com", "ideone.com",
    "paste.debian.net", "0bin.net", "privatebin.net", "paste.centos.org", "termbin.com",
]

CODE_HOSTS = ["github.com", "gitlab.com", "bitbucket.org", "sourceforge.net", "codeberg.org"]

CLOUD_PATTERNS = [
    ("s3.amazonaws.com", "Bucket Amazon S3"),
    ("storage.googleapis.com", "Bucket Google Cloud Storage"),
    ("blob.core.windows.net", "Blob Storage do Azure"),
    ("digitaloceanspaces.com", "DigitalOcean Spaces"),
    ("firebaseio.com", "Banco de dados Firebase"),
    ("herokuapp.com", "Aplicação hospedada na Heroku"),
]

VULN_SOURCES = [
    ("site:exploit-db.com", "Referência em Exploit-DB", "REFERENCE"),
    ("site:hackerone.com", "Menção em relatório público do HackerOne", "REFERENCE"),
    ("site:bugcrowd.com", "Menção em relatório público do Bugcrowd", "REFERENCE"),
    ("site:nvd.nist.gov", "Registro no National Vulnerability Database", "REFERENCE"),
    ("site:cve.mitre.org", "Registro CVE associado", "REFERENCE"),
    ("site:huntr.dev", "Relatório de vulnerabilidade em open source", "REFERENCE"),
    ("site:seclists.org", "Discussão em mailing list de segurança", "REFERENCE"),
    ("site:packetstormsecurity.com", "Referência no Packet Storm", "REFERENCE"),
    ("intext:\"responsible disclosure\"", "Página de disclosure responsável", "REFERENCE"),
    ("intext:\"security advisory\"", "Advisory de segurança público", "POSSIBLE_VULNERABILITY"),
    ("intext:\"vulnerability report\"", "Relatório de vulnerabilidade público", "POSSIBLE_VULNERABILITY"),
    ("intext:\"CVE-\"", "Menção direta a identificador CVE", "POSSIBLE_VULNERABILITY"),
    ("inurl:security.txt", "Arquivo security.txt (RFC 9116)", "EXPOSURE_FOUND"),
    ("intext:\"proof of concept\"", "Possível PoC público referenciando o alvo", "INCONCLUSIVE"),
    ("intext:\"unpatched\"", "Menção a falha não corrigida", "POSSIBLE_VULNERABILITY"),
]

LOG_KEYWORDS = [
    "error", "exception", "stack trace", "debug", "access log", "password",
    "failed login", "traceback", "warning", "fatal",
]


def make_id(category: str, template: str) -> str:
    digest = hashlib.sha1(f"{category}|{template}".encode()).hexdigest()[:10]
    return f"{category.upper()[:4]}-{digest}"


def entry(category: str, name: str, template: str, description: str,
          severity: str, tags: List[str], dtype: str = "generated",
          source: str = "built-in", active: bool = True,
          evidence_type: str = "EXPOSURE_FOUND") -> Dict:
    return {
        "id": make_id(category, template),
        "category": category,
        "name": name,
        "template": template,
        "description": description,
        "severity": severity,
        "tags": tags,
        "type": dtype,
        "source": source,
        "active": active,
        "evidence_type": evidence_type,
    }


def build_files_category() -> List[Dict]:
    out = []
    for ext in FILE_EXTENSIONS_DOCS + FILE_EXTENSIONS_DATA + FILE_EXTENSIONS_ARCHIVE + FILE_EXTENSIONS_KEYS:
        out.append(entry(
            "files", f"Arquivos .{ext} indexados",
            "site:{DOMAIN} filetype:%s" % ext,
            f"Localizar arquivos do tipo .{ext} indexados publicamente relacionados ao domínio.",
            "MEDIUM" if ext in FILE_EXTENSIONS_KEYS + ["sql", "env", "bak", "backup"] else "LOW",
            ["files", ext],
        ))
        for kw in SENSITIVE_KEYWORDS:
            sev = "HIGH" if ext in FILE_EXTENSIONS_KEYS + ["sql", "env"] or "password" in kw or "secret" in kw or "credential" in kw else "MEDIUM"
            out.append(entry(
                "files", f".{ext} contendo \"{kw}\"",
                "site:{DOMAIN} filetype:%s \"%s\"" % (ext, kw),
                f"Localizar arquivos .{ext} indexados que mencionam \"{kw}\".",
                sev,
                ["files", ext, "keyword"],
            ))
    return out


def build_documents_category() -> List[Dict]:
    out = []
    doc_keywords = [
        "invoice", "resume", "curriculum vitae", "contract", "meeting minutes",
        "presentation", "budget", "salary", "employee list", "internal use only",
        "confidential", "draft", "proposal", "financial statement", "org chart",
    ]
    for ext in ["pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx"]:
        for kw in doc_keywords:
            out.append(entry(
                "documents", f"Documento .{ext} — \"{kw}\"",
                "site:{DOMAIN} filetype:%s intext:\"%s\"" % (ext, kw),
                f"Localizar documentos .{ext} indexados relacionados a \"{kw}\".",
                "MEDIUM",
                ["documents", ext, "content"],
            ))
    return out


def build_exposure_category() -> List[Dict]:
    out = []
    for kw in DIRECTORY_KEYWORDS:
        out.append(entry(
            "exposure", f"Diretório listado — {kw}",
            "site:{DOMAIN} intitle:\"index of\" \"%s\"" % kw,
            f"Localizar listagem de diretório indexada contendo referência a \"{kw}\".",
            "HIGH" if kw in [".git", ".svn", "secrets", "database", "config"] else "MEDIUM",
            ["exposure", "directory-listing"],
        ))
        out.append(entry(
            "exposure", f"URL contendo /{kw}",
            "site:{DOMAIN} inurl:%s" % kw,
            f"Localizar URLs indexadas contendo o caminho \"{kw}\".",
            "MEDIUM",
            ["exposure", "inurl"],
        ))
    for kw in SENSITIVE_KEYWORDS:
        out.append(entry(
            "exposure", f"Conteúdo público mencionando \"{kw}\"",
            "site:{DOMAIN} intext:\"%s\"" % kw,
            f"Localizar páginas indexadas que mencionam \"{kw}\", potencialmente reveladoras.",
            "MEDIUM",
            ["exposure", "content"],
        ))
        out.append(entry(
            "exposure", f"Título de página contendo \"{kw}\"",
            "site:{DOMAIN} intitle:\"%s\"" % kw,
            f"Localizar páginas cujo título contém \"{kw}\".",
            "LOW",
            ["exposure", "title"],
        ))
        for dir_kw in DIRECTORY_KEYWORDS[:12]:
            out.append(entry(
                "exposure", f"/{dir_kw} + \"{kw}\"",
                "site:{DOMAIN} inurl:%s intext:\"%s\"" % (dir_kw, kw),
                f"Localizar páginas sob /{dir_kw} que mencionem \"{kw}\".",
                "MEDIUM",
                ["exposure", "combo"],
            ))
    return out


def build_credentials_category() -> List[Dict]:
    out = []
    cred_files = ["env", "pem", "key", "ppk", "p12", "pfx", "sql", "log", "json", "yml", "yaml", "conf", "cfg", "bak"]
    cred_keywords = [
        "password", "senha", "api_key", "apikey", "secret", "token", "aws_secret_access_key",
        "db_password", "private_key", "credentials", "access_token", "client_secret",
    ]
    for ext in cred_files:
        out.append(entry(
            "credentials", f"Arquivo .{ext} publicamente indexado",
            "site:{DOMAIN} filetype:%s" % ext,
            f"Verificar se arquivos .{ext} — comumente usados para configuração/segredos — estão indexados publicamente.",
            "HIGH",
            ["credentials", ext],
        ))
        for kw in cred_keywords[:6]:
            out.append(entry(
                "credentials", f".{ext} mencionando \"{kw}\"",
                "site:{DOMAIN} filetype:%s intext:\"%s\"" % (ext, kw),
                f"Localizar arquivos .{ext} indexados que mencionam \"{kw}\" — possível exposição de segredo.",
                "HIGH",
                ["credentials", ext, "secret"],
            ))
    specific = [
        ("inurl:wp-config.php", "wp-config.php exposto", "Arquivo de configuração do WordPress potencialmente exposto."),
        ("inurl:.env", "Arquivo .env exposto por URL", "Variáveis de ambiente potencialmente expostas via URL direta."),
        ("inurl:.git/config", "Configuração Git exposta", "Diretório .git exposto publicamente, revelando histórico de código."),
        ("intext:\"BEGIN RSA PRIVATE KEY\"", "Chave privada RSA indexada", "Conteúdo de chave privada potencialmente indexado publicamente."),
        ("intext:\"BEGIN OPENSSH PRIVATE KEY\"", "Chave privada OpenSSH indexada", "Conteúdo de chave privada OpenSSH potencialmente indexado."),
        ("inurl:credentials.json", "credentials.json exposto", "Arquivo de credenciais de serviço (ex.: Google Cloud) potencialmente exposto."),
        ("inurl:.htpasswd", ".htpasswd exposto", "Arquivo de autenticação básica potencialmente exposto."),
        ("inurl:aws/credentials", "Credenciais AWS expostas", "Arquivo de credenciais da AWS potencialmente exposto."),
    ]
    for template, name, desc in specific:
        out.append(entry(
            "credentials", name, "site:{DOMAIN} %s" % template, desc, "HIGH",
            ["credentials", "specific"],
        ))
    return out


def build_repositories_category() -> List[Dict]:
    out = []
    keywords = SENSITIVE_KEYWORDS + ["password", "secret", "api_key", "token", "config", ".env", "aws_secret"]
    for host in CODE_HOSTS:
        out.append(entry(
            "repositories", f"Menções ao domínio em {host}",
            "site:%s \"{DOMAIN}\"" % host,
            f"Localizar repositórios ou páginas em {host} que mencionem o domínio-alvo.",
            "LOW",
            ["repositories", host],
        ))
        for kw in keywords:
            out.append(entry(
                "repositories", f"{host} — \"{kw}\" + domínio",
                "site:%s \"{DOMAIN}\" \"%s\"" % (host, kw),
                f"Localizar conteúdo em {host} combinando o domínio-alvo com \"{kw}\".",
                "MEDIUM",
                ["repositories", host, "keyword"],
            ))
    return out


def build_paste_sites_category() -> List[Dict]:
    out = []
    keywords = ["password", "leak", "dump", "credentials", "email", "database", "combo", "config", "token", "breach"]
    for site in PASTE_SITES:
        out.append(entry(
            "paste-sites", f"Menções ao domínio em {site}",
            "site:%s \"{DOMAIN}\"" % site,
            f"Localizar conteúdo em {site} que mencione o domínio-alvo.",
            "MEDIUM",
            ["paste", site],
        ))
        for kw in keywords:
            out.append(entry(
                "paste-sites", f"{site} — \"{kw}\" + domínio",
                "site:%s \"{DOMAIN}\" \"%s\"" % (site, kw),
                f"Localizar conteúdo em {site} combinando o domínio-alvo com \"{kw}\".",
                "HIGH",
                ["paste", site, "keyword"],
            ))
    return out


def build_cloud_category() -> List[Dict]:
    out = []
    keywords = ["backup", "config", "private", "confidential", "database", "export", "internal"]
    for pattern, desc in CLOUD_PATTERNS:
        out.append(entry(
            "cloud", f"Recursos em {pattern} associados ao domínio",
            "site:%s \"{DOMAIN}\"" % pattern,
            f"{desc} potencialmente associado ao domínio-alvo.",
            "MEDIUM",
            ["cloud", pattern],
        ))
        for kw in keywords:
            out.append(entry(
                "cloud", f"{pattern} — \"{kw}\"",
                "site:%s \"{DOMAIN}\" \"%s\"" % (pattern, kw),
                f"{desc} contendo referência a \"{kw}\".",
                "HIGH",
                ["cloud", pattern, "keyword"],
            ))
    return out


def build_directories_category() -> List[Dict]:
    out = []
    phrasings = ["intitle:\"index of\"", "intitle:\"index of /\"", "intitle:\"Index of\""]
    for kw in DIRECTORY_KEYWORDS:
        for phrasing in phrasings:
            out.append(entry(
                "directories", f"Listagem — {kw} ({phrasing})",
                "site:{DOMAIN} %s \"%s\"" % (phrasing, kw),
                f"Localizar listagem de diretório aberta contendo \"{kw}\".",
                "HIGH" if kw in [".git", ".svn", "secrets", "database"] else "MEDIUM",
                ["directories", "listing"],
            ))
        for ext in FILE_EXTENSIONS_ARCHIVE + FILE_EXTENSIONS_DATA:
            out.append(entry(
                "directories", f"Listagem de /{kw} com .{ext}",
                "site:{DOMAIN} intitle:\"index of\" \"%s\" filetype:%s" % (kw, ext),
                f"Localizar listagem de diretório \"{kw}\" que exponha arquivos .{ext}.",
                "HIGH",
                ["directories", "listing", ext],
            ))
    return out


def build_cloud_secrets_category() -> List[Dict]:
    """Dorks curados manualmente (não combinatórios) focados em segredos de
    infraestrutura como código e pipelines CI/CD — categoria de alto valor
    real em engajamentos de red team, então não faz sentido gerar por
    combinação bruta; cada entrada aqui foi escolhida a dedo."""
    specific = [
        ("filetype:tfstate", "Terraform state file exposto", "Arquivos .tfstate frequentemente contêm segredos em texto puro (senhas, chaves privadas, tokens) gerados durante o provisionamento de infraestrutura.", "HIGH"),
        ("intext:\"terraform.tfvars\"", "Variáveis Terraform indexadas", "Arquivo de variáveis do Terraform, comumente usado para passar credenciais ao provisionamento.", "HIGH"),
        ("inurl:kubeconfig", "kubeconfig exposto", "Arquivo de configuração do Kubernetes, dá acesso administrativo ao cluster se exposto.", "HIGH"),
        ("filetype:yaml intext:\"kind: Secret\"", "Manifesto Kubernetes Secret indexado", "Manifesto YAML do tipo Secret do Kubernetes, geralmente contém dados sensíveis em base64.", "HIGH"),
        ("intext:\"ANSIBLE_VAULT\"", "Ansible Vault indexado", "Arquivo criptografado do Ansible Vault — a presença já indica automação de infraestrutura no alvo.", "MEDIUM"),
        ("inurl:.aws/credentials", "Credenciais AWS (.aws/credentials) expostas", "Arquivo de credenciais da AWS CLI potencialmente exposto publicamente.", "HIGH"),
        ("intext:\"aws_secret_access_key\"", "AWS secret access key indexada", "Menção direta a uma chave secreta da AWS em conteúdo indexado.", "HIGH"),
        ("intext:\"AKIA\" filetype:env", "Padrão de Access Key ID da AWS em .env", "Prefixo AKIA é característico de Access Key IDs da AWS — indício forte de credencial exposta.", "HIGH"),
        ("intext:\"-----BEGIN PGP PRIVATE KEY BLOCK-----\"", "Chave privada PGP indexada", "Bloco de chave privada PGP potencialmente indexado publicamente.", "HIGH"),
        ("intext:\"xoxb-\"", "Token de bot do Slack (xoxb-) indexado", "Padrão de token de bot do Slack — se válido, permite ações na workspace associada.", "HIGH"),
        ("intext:\"hooks.slack.com/services\"", "Webhook do Slack indexado", "URL de webhook do Slack potencialmente exposta, permite postar mensagens na workspace.", "MEDIUM"),
        ("intext:\"sk_live_\"", "Chave de API Stripe (live) indexada", "Padrão de chave de API do Stripe em modo produção — alto risco financeiro se válida.", "HIGH"),
        ("intext:\"-----BEGIN OPENSSH PRIVATE KEY-----\" filetype:txt", "Chave OpenSSH indexada em .txt", "Conteúdo de chave privada OpenSSH colado/indexado em um arquivo de texto simples.", "HIGH"),
        ("inurl:.circleci/config.yml", "Configuração do CircleCI exposta", "Arquivo de pipeline do CircleCI, pode revelar variáveis de ambiente e passos de deploy.", "MEDIUM"),
        ("inurl:.github/workflows filetype:yml", "Workflow do GitHub Actions indexado", "Arquivo de workflow do GitHub Actions, pode revelar segredos referenciados ou lógica de deploy.", "LOW"),
        ("intext:\"DATABASE_URL=\" filetype:env", "Connection string de banco em .env", "String de conexão de banco de dados (geralmente com credenciais embutidas) em arquivo .env.", "HIGH"),
        ("inurl:.npmrc intext:_authToken", "Token de autenticação npm exposto", "Arquivo .npmrc com token de autenticação para registries privados do npm.", "HIGH"),
        ("inurl:.pgpass", "Arquivo .pgpass exposto", "Arquivo de credenciais do PostgreSQL (usuário/senha em texto puro).", "HIGH"),
        ("inurl:.netrc", "Arquivo .netrc exposto", "Arquivo com credenciais de login para hosts remotos (FTP, APIs, etc.).", "HIGH"),
        ("inurl:.my.cnf intext:password", "Credenciais MySQL (.my.cnf) expostas", "Arquivo de configuração do cliente MySQL com senha em texto puro.", "HIGH"),
    ]
    out = []
    for template, name, desc, severity in specific:
        out.append(entry(
            "cloud-secrets", name, "site:{DOMAIN} %s" % template, desc, severity,
            ["cloud-secrets", "curated"],
        ))
    return out


def build_technology_category() -> List[Dict]:
    out = []
    for path, desc in TECH_ENDPOINTS:
        out.append(entry(
            "technology", f"Endpoint técnico: {path}",
            "site:{DOMAIN} inurl:%s" % path,
            f"{desc} — indício de tecnologia em uso, indexado publicamente.",
            "MEDIUM" if path in [".env", ".git/HEAD", "id_rsa", "credentials.json", ".htpasswd"] else "INFO",
            ["technology", "fingerprint"],
        ))
    return out


def build_vulnerabilities_category() -> List[Dict]:
    out = []
    for site_op, desc, evidence_type in VULN_SOURCES:
        out.append(entry(
            "vulnerabilities", desc,
            "%s \"{DOMAIN}\"" % site_op,
            f"{desc} relacionado ao domínio-alvo. Apenas referência pública — não implica exploração.",
            "MEDIUM" if evidence_type == "POSSIBLE_VULNERABILITY" else "INFO",
            ["vulnerabilities", "reference"],
            evidence_type=evidence_type,
        ))
    return out


def build_subdomains_category() -> List[Dict]:
    out = [
        entry("subdomains", "Subdomínios indexados (busca ampla)",
              "site:*.{DOMAIN}",
              "Busca ampla por subdomínios indexados. Complementa a descoberta via Certificate Transparency.",
              "INFO", ["subdomains", "discovery"]),
        entry("subdomains", "Subdomínios indexados excluindo www",
              "site:*.{DOMAIN} -site:www.{DOMAIN}",
              "Busca por subdomínios indexados diferentes do www.",
              "INFO", ["subdomains", "discovery"]),
    ]
    return out


def build_backups_category() -> List[Dict]:
    out = []
    for ext in FILE_EXTENSIONS_ARCHIVE:
        out.append(entry(
            "backups", f"Backup .{ext} indexado",
            "site:{DOMAIN} filetype:%s" % ext,
            f"Localizar arquivos de backup .{ext} indexados publicamente.",
            "HIGH",
            ["backups", ext],
        ))
        for kw in ["backup", "database dump", "old", "archive", "full backup", "site backup", "db backup", "export", "dump", "snapshot"]:
            out.append(entry(
                "backups", f".{ext} — \"{kw}\"",
                "site:{DOMAIN} filetype:%s \"%s\"" % (ext, kw),
                f"Localizar arquivos .{ext} indexados relacionados a \"{kw}\".",
                "HIGH",
                ["backups", ext, "keyword"],
            ))
    return out


def build_configuration_category() -> List[Dict]:
    out = []
    for ext in ["env", "yml", "yaml", "conf", "cfg", "ini", "ovpn", "json", "toml"]:
        out.append(entry(
            "configuration", f"Configuração .{ext} indexada",
            "site:{DOMAIN} filetype:%s" % ext,
            f"Localizar arquivos de configuração .{ext} indexados publicamente.",
            "HIGH",
            ["configuration", ext],
        ))
        for kw in CONFIG_KEYWORDS:
            out.append(entry(
                "configuration", f".{ext} — \"{kw}\"",
                "site:{DOMAIN} filetype:%s \"%s\"" % (ext, kw),
                f"Localizar arquivos .{ext} indexados mencionando \"{kw}\".",
                "HIGH",
                ["configuration", ext, "keyword"],
            ))
    return out


def build_logs_category() -> List[Dict]:
    out = [entry(
        "logs", "Arquivos .log indexados",
        "site:{DOMAIN} filetype:log",
        "Localizar arquivos de log indexados publicamente.",
        "MEDIUM", ["logs"],
    )]
    for kw in LOG_KEYWORDS:
        out.append(entry(
            "logs", f".log — \"{kw}\"",
            "site:{DOMAIN} filetype:log \"%s\"" % kw,
            f"Localizar arquivos de log mencionando \"{kw}\".",
            "MEDIUM",
            ["logs", "keyword"],
        ))
        out.append(entry(
            "logs", f"URL de logs — \"{kw}\"",
            "site:{DOMAIN} inurl:log \"%s\"" % kw,
            f"Localizar páginas/URLs de log mencionando \"{kw}\".",
            "LOW",
            ["logs", "inurl"],
        ))
    return out


def build_indexes_category() -> List[Dict]:
    out = []
    for ext in ["pdf", "zip", "mp4", "mp3", "csv", "xls", "sql", "bak", "doc", "rar"]:
        out.append(entry(
            "indexes", f"Listagem indexando .{ext}",
            "site:{DOMAIN} intitle:\"index of\" \"%s\"" % ext,
            f"Localizar listagens de diretório que indexam arquivos .{ext}.",
            "MEDIUM",
            ["indexes", ext],
        ))
        out.append(entry(
            "indexes", f"Cache/índice de .{ext}",
            "site:{DOMAIN} filetype:%s inurl:index" % ext,
            f"Localizar páginas de índice relacionadas a arquivos .{ext}.",
            "LOW",
            ["indexes", ext],
        ))
        out.append(entry(
            "indexes", f"Parent directory + .{ext}",
            "site:{DOMAIN} \"parent directory\" \"%s\"" % ext,
            f"Localizar listagens estilo Apache 'Parent Directory' contendo .{ext}.",
            "MEDIUM",
            ["indexes", ext],
        ))
    return out


def generate_all() -> Dict[str, List[Dict]]:
    return {
        "exposure": build_exposure_category(),
        "files": build_files_category(),
        "documents": build_documents_category(),
        "credentials": build_credentials_category(),
        "repositories": build_repositories_category(),
        "paste-sites": build_paste_sites_category(),
        "cloud": build_cloud_category(),
        "cloud-secrets": build_cloud_secrets_category(),
        "directories": build_directories_category(),
        "technology": build_technology_category(),
        "vulnerabilities": build_vulnerabilities_category(),
        "subdomains": build_subdomains_category(),
        "backups": build_backups_category(),
        "configuration": build_configuration_category(),
        "logs": build_logs_category(),
        "indexes": build_indexes_category(),
    }


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    categories = generate_all()
    total = 0
    counts = {}
    for category, dorks in categories.items():
        # remove duplicados por id (pode acontecer se dois templates colidirem)
        seen = {}
        for d in dorks:
            seen[d["id"]] = d
        unique = list(seen.values())
        counts[category] = len(unique)
        total += len(unique)
        with open(OUTPUT_DIR / f"{category}.json", "w", encoding="utf-8") as fh:
            json.dump(unique, fh, indent=2, ensure_ascii=False)

    with open(OUTPUT_DIR / "_manifest.json", "w", encoding="utf-8") as fh:
        json.dump({"total": total, "by_category": counts}, fh, indent=2, ensure_ascii=False)

    print(f"Base de dorks gerada: {total} dorks em {len(categories)} categorias.")
    for cat, n in counts.items():
        print(f"  - {cat}: {n}")


if __name__ == "__main__":
    main()

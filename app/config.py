"""
Configuração central do Investigador.

Todas as configurações persistentes ficam em um JSON dentro do diretório
de dados do usuário, para que o app funcione sem variáveis de ambiente
obrigatórias e sem depender de um `.env`.
"""
from __future__ import annotations

import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any, Dict

APP_NAME = "investigador"

# Diretório de dados do usuário (segue o padrão XDG, cai em ~/.investigador
# se XDG_DATA_HOME não existir — funciona igual em Arch, Debian e Termux).
def _default_data_dir() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / APP_NAME
    termux_home = os.environ.get("HOME")
    if termux_home:
        return Path(termux_home) / ".local" / "share" / APP_NAME
    return Path.home() / ".local" / "share" / APP_NAME


DATA_DIR = Path(os.environ.get("INVESTIGADOR_DATA_DIR", _default_data_dir()))
DB_PATH = DATA_DIR / "investigador.sqlite3"
SETTINGS_PATH = DATA_DIR / "settings.json"
LOG_DIR = DATA_DIR / "logs"

# Diretório do código-fonte instalado (onde estão os dorks padrão, estáticos etc.)
APP_ROOT = Path(__file__).resolve().parent
DORKS_DIR = APP_ROOT / "data" / "dorks"
TECH_SIGNATURES_PATH = APP_ROOT / "data" / "tech_signatures.json"
STATIC_DIR = APP_ROOT / "static"

DEFAULT_SETTINGS: Dict[str, Any] = {
    "port": 8765,
    "host": "127.0.0.1",
    "theme": "purple",  # purple | green | red | yellow
    "open_browser": True,
    "max_concurrent_requests": 1,
    "request_delay_ms": 1500,
    "timeout_seconds": 10,
    "enabled_dork_categories": "*",  # "*" = todas
    "search_provider": "duckduckgo",  # none | duckduckgo | google_cse | bing | serper
    "google_cse_api_key": "",
    "google_cse_cx": "",
    "bing_api_key": "",
    "serper_api_key": "",
    "searxng_url": "",
    "cache_enabled": True,
    "cache_ttl_dns": 3600,
    "cache_ttl_whois": 86400,
    "cache_ttl_technology": 3600,
    "cache_ttl_subdomains": 21600,
    "user_agent": "InvestigadorOSINT/1.0 (+local-research-tool)",
    "csrf_token": secrets.token_hex(16),
}


def ensure_dirs() -> None:
    DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def load_settings() -> Dict[str, Any]:
    ensure_dirs()
    if not SETTINGS_PATH.exists():
        save_settings(DEFAULT_SETTINGS.copy())
        return DEFAULT_SETTINGS.copy()
    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError):
        data = {}
    merged = DEFAULT_SETTINGS.copy()
    merged.update(data)
    return merged


def save_settings(settings: Dict[str, Any]) -> None:
    ensure_dirs()
    fd, temporary = tempfile.mkstemp(prefix=".settings-", dir=DATA_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(settings, fh, indent=2, ensure_ascii=False)
        os.replace(temporary, SETTINGS_PATH)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def update_settings(partial: Dict[str, Any]) -> Dict[str, Any]:
    current = load_settings()
    current.update(partial)
    save_settings(current)
    return current

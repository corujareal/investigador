from __future__ import annotations

from fastapi import APIRouter

from .. import config, db
from ..models import SettingsUpdateRequest
from ..modules import search_providers

router = APIRouter(prefix="/api/settings", tags=["settings"])


def _redact(settings: dict) -> dict:
    redacted = settings.copy()
    for key in ("google_cse_api_key", "bing_api_key", "serper_api_key", "csrf_token"):
        if redacted.get(key):
            redacted[key] = "•" * 8
    return redacted


@router.get("")
async def get_settings():
    return _redact(config.load_settings())


@router.put("")
async def update_settings(payload: SettingsUpdateRequest):
    partial = {k: v for k, v in payload.dict().items() if v is not None}
    updated = config.update_settings(partial)
    return _redact(updated)


@router.post("/test-connection")
async def test_connection():
    """Faz UMA única consulta de teste contra o provedor configurado e
    devolve na hora se está funcionando ou bloqueado — para não fazer o
    usuário esperar um scan inteiro só para descobrir isso no final."""
    settings = config.load_settings()
    provider = settings.get("search_provider", "duckduckgo")
    if provider == "none":
        return {"provider": provider, "ok": False, "message": "Verificação desativada nas Configurações."}

    result = await search_providers.verify_query("site:example.com test", settings, timeout=8.0)
    if result.checked:
        return {"provider": provider, "ok": True, "message": f"{provider} respondendo normalmente ({result.result_count} resultados na consulta de teste)."}
    return {
        "provider": provider,
        "ok": False,
        "blocked": result.blocked,
        "message": result.error or "Falha desconhecida ao testar o provedor.",
    }


@router.get("/cache")
async def get_cache_stats():
    return {"stats": db.cache_stats()}


@router.delete("/cache")
async def clear_cache(category: str | None = None):
    removed = db.clear_cache(category)
    return {"status": "cleared", "removed": removed, "category": category or "all"}

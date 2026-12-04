"""
Cache com TTL por categoria (seção 33 da especificação).

Evita repetir DNS/WHOIS/fingerprinting/descoberta de subdomínios para o
mesmo alvo dentro da janela de validade — reduz requisições duplicadas,
acelera reanálises do mesmo domínio e poupa o alvo de tráfego repetido
desnecessário.

O cache é por (categoria, alvo) — não por análise — então rodar uma nova
análise do mesmo domínio minutos depois reaproveita o que já foi
descoberto, mas um domínio diferente nunca reaproveita o cache de outro.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

from .. import db

DEFAULT_TTL_SECONDS: Dict[str, int] = {
    "dns": 3600,          # 1h — DNS muda pouco, mas não é estático
    "whois": 86400,       # 24h — registro de domínio quase nunca muda no mesmo dia
    "technology": 3600,   # 1h — front-end pode mudar com deploys
    "subdomains": 21600,  # 6h — Certificate Transparency não é instantâneo mesmo sem cache
}


def _make_key(category: str, target: str) -> str:
    return f"{category}:{target.lower()}"


def get_cached(category: str, target: str) -> Optional[Dict[str, Any]]:
    entry = db.get_cache_entry(_make_key(category, target))
    if not entry:
        return None
    if entry["cached_at"] + entry["ttl_seconds"] < time.time():
        return None  # expirado — trata como cache miss, não apaga (será sobrescrito no próximo set)
    import json
    return json.loads(entry["data_json"])


def set_cached(category: str, target: str, data: Dict[str, Any], ttl_seconds: Optional[int] = None) -> None:
    ttl = ttl_seconds if ttl_seconds is not None else DEFAULT_TTL_SECONDS.get(category, 3600)
    db.set_cache_entry(_make_key(category, target), category, data, ttl)


def cache_age_seconds(category: str, target: str) -> Optional[float]:
    entry = db.get_cache_entry(_make_key(category, target))
    if not entry:
        return None
    return time.time() - entry["cached_at"]

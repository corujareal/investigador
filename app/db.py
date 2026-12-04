"""
Camada de persistência em SQLite.

Guarda: histórico de análises, resultados de dorks por análise, e dorks
personalizados criados pelo usuário (fora da base padrão, sem precisar
editar o código-fonte).
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT 'domain',
    created_at REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    summary_json TEXT
);

CREATE TABLE IF NOT EXISTS dork_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    dork_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    query TEXT NOT NULL,
    status TEXT NOT NULL,
    result_count INTEGER NOT NULL DEFAULT 0,
    evidence_json TEXT,
    search_url TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    module TEXT NOT NULL,
    finding TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 0,
    source_kind TEXT NOT NULL,   -- OFFLINE_SOURCE | LIVE_PUBLIC_SOURCE
    detail_json TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_dorks (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    name TEXT NOT NULL,
    template TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL DEFAULT 'INFO',
    tags TEXT,
    type TEXT NOT NULL DEFAULT 'custom',
    source TEXT NOT NULL DEFAULT 'user',
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS dork_overrides (
    dork_id TEXT PRIMARY KEY,
    active INTEGER NOT NULL DEFAULT 1
);

-- Modelo de Asset: representação estruturada e deduplicada de tudo que o
-- Investigador descobre sobre a superfície pública de um alvo (domínio,
-- subdomínio, IP, tecnologia, certificado...). Antes disso, essa informação
-- só existia solta dentro de blobs JSON em `evidence` — sem deduplicação
-- entre fontes e sem um identificador estável por ativo.
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    type TEXT NOT NULL,           -- domain | subdomain | ip | url | certificate | technology | service | organization
    value TEXT NOT NULL,          -- valor normalizado (ex.: "api.example.com", "203.0.113.10", "nginx")
    source TEXT NOT NULL,         -- provider que descobriu este ativo (ex.: "dns", "crt.sh", "techfingerprint")
    confidence INTEGER NOT NULL DEFAULT 50,
    status TEXT NOT NULL DEFAULT 'UNVERIFIED',  -- UNVERIFIED | LIVE | INACTIVE | UNKNOWN
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    metadata_json TEXT,
    UNIQUE(analysis_id, type, value)
);

-- Resultado bruto de cada execução de provider — permite reconstruir
-- "Provider Health" (latência, sucesso/falha/indisponível) sem precisar
-- inferir isso a partir de texto livre dentro de `evidence`.
CREATE TABLE IF NOT EXISTS provider_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    category TEXT NOT NULL,       -- DNS | RDAP | WHOIS | CERTIFICATE | SUBDOMAIN | SEARCH | TECHNOLOGY ...
    status TEXT NOT NULL,         -- OK | NO_RESULT | UNAVAILABLE | FAILED | TIMEOUT
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    created_at REAL NOT NULL
);

-- Cache com TTL por categoria (seção 33 da especificação): evita repetir
-- DNS/WHOIS/fingerprinting/subdomínios para o mesmo alvo dentro da janela
-- de validade, reduzindo requisições duplicadas e acelerando reanálises.
CREATE TABLE IF NOT EXISTS provider_cache (
    cache_key TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    data_json TEXT NOT NULL,
    cached_at REAL NOT NULL,
    ttl_seconds INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dork_results_analysis ON dork_results(analysis_id);
CREATE INDEX IF NOT EXISTS idx_evidence_analysis ON evidence(analysis_id);
CREATE INDEX IF NOT EXISTS idx_assets_analysis ON assets(analysis_id);
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(analysis_id, type);
CREATE INDEX IF NOT EXISTS idx_provider_results_analysis ON provider_results(analysis_id);
"""


def get_conn() -> sqlite3.Connection:
    config.ensure_dirs()
    conn = sqlite3.connect(str(config.DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(r["name"] == column for r in rows)


def _migrate(conn: sqlite3.Connection) -> None:
    """Migração leve: adiciona colunas novas a tabelas já existentes sem
    apagar dados. SQLite não suporta 'ADD COLUMN IF NOT EXISTS', então
    checamos manualmente antes de cada ALTER TABLE."""
    if not _column_exists(conn, "dork_results", "finding_status"):
        conn.execute("ALTER TABLE dork_results ADD COLUMN finding_status TEXT NOT NULL DEFAULT 'NEW'")
    if not _column_exists(conn, "dork_results", "notes"):
        conn.execute("ALTER TABLE dork_results ADD COLUMN notes TEXT")


def init_db() -> None:
    conn = get_conn()
    try:
        conn.executescript(SCHEMA)
        _migrate(conn)
        conn.commit()
    finally:
        conn.close()


@contextmanager
def session() -> Iterator[sqlite3.Connection]:
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---- Analyses -------------------------------------------------------------

def create_analysis(target: str, target_type: str = "domain") -> int:
    with session() as conn:
        cur = conn.execute(
            "INSERT INTO analyses (target, target_type, created_at, status) VALUES (?, ?, ?, 'running')",
            (target, target_type, time.time()),
        )
        return cur.lastrowid


def create_manual_analysis(target: str, target_type: str = "domain") -> int:
    """Cria uma análise no modo manual — sem rodar DNS/WHOIS/fingerprinting/
    verificação automática. Serve só como um "recipiente" para o usuário
    marcar, um por um, quais dorks ele mesmo conferiu e encontraram algo."""
    with session() as conn:
        cur = conn.execute(
            "INSERT INTO analyses (target, target_type, created_at, status, summary_json) VALUES (?, ?, ?, 'manual', ?)",
            (target, target_type, time.time(), json.dumps({"mode": "manual", "marked": 0}, ensure_ascii=False)),
        )
        return cur.lastrowid


def update_analysis_summary(analysis_id: int, summary: Dict[str, Any]) -> None:
    with session() as conn:
        conn.execute(
            "UPDATE analyses SET summary_json = ? WHERE id = ?",
            (json.dumps(summary, ensure_ascii=False), analysis_id),
        )


def finish_analysis(analysis_id: int, summary: Dict[str, Any]) -> None:
    with session() as conn:
        conn.execute(
            "UPDATE analyses SET status = 'done', summary_json = ? WHERE id = ?",
            (json.dumps(summary, ensure_ascii=False), analysis_id),
        )


def list_analyses(limit: int = 100) -> List[Dict[str, Any]]:
    with session() as conn:
        rows = conn.execute(
            "SELECT * FROM analyses ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_analysis(analysis_id: int) -> Optional[Dict[str, Any]]:
    with session() as conn:
        row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        return dict(row) if row else None


def get_previous_analysis(target: str, before_id: int) -> Optional[Dict[str, Any]]:
    """Última análise concluída para o MESMO alvo, anterior a esta — usada
    para calcular o que mudou entre scans (seção 25/26 da especificação:
    histórico e timeline)."""
    with session() as conn:
        row = conn.execute(
            "SELECT * FROM analyses WHERE target = ? AND id < ? AND status = 'done' ORDER BY id DESC LIMIT 1",
            (target, before_id),
        ).fetchone()
        return dict(row) if row else None


def delete_analysis(analysis_id: int) -> None:
    with session() as conn:
        conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))


# ---- Dork results -----------------------------------------------------------

def bulk_insert_dork_results(analysis_id: int, results: List[Dict[str, Any]]) -> None:
    with session() as conn:
        conn.executemany(
            """INSERT INTO dork_results
               (analysis_id, dork_id, category, severity, query, status, result_count, evidence_json, search_url)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    analysis_id,
                    r["dork_id"],
                    r["category"],
                    r["severity"],
                    r["query"],
                    r["status"],
                    r.get("result_count", 0),
                    json.dumps(r.get("evidence", {}), ensure_ascii=False),
                    r["search_url"],
                )
                for r in results
            ],
        )


def get_dork_results(analysis_id: int, only_with_results: bool = True, include_false_positives: bool = False,
                      order_by: str = "severity") -> List[Dict[str, Any]]:
    with session() as conn:
        query = "SELECT * FROM dork_results WHERE analysis_id = ?"
        if only_with_results:
            query += " AND result_count > 0"
        if not include_false_positives:
            query += " AND finding_status != 'FALSE_POSITIVE'"
        if order_by == "count_asc":
            # Prioriza os achados mais ESPECÍFICOS/raros primeiro — um dork
            # com 1-2 resultados costuma ser mais preciso e relevante de
            # investigar do que um com centenas (que tende a ser genérico
            # demais para ser útil).
            query += " ORDER BY result_count ASC, CASE severity WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 WHEN 'LOW' THEN 2 ELSE 3 END"
        else:
            query += " ORDER BY CASE severity WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 WHEN 'LOW' THEN 2 ELSE 3 END, result_count DESC"
        rows = conn.execute(query, (analysis_id,)).fetchall()
        return [dict(r) for r in rows]


VALID_FINDING_STATUSES = ("NEW", "CONFIRMED", "FALSE_POSITIVE", "RESOLVED", "IGNORED")


def update_finding_status(dork_result_row_id: int, status: str, notes: Optional[str] = None) -> bool:
    if status not in VALID_FINDING_STATUSES:
        raise ValueError(f"Status inválido: {status}. Use um de {VALID_FINDING_STATUSES}.")
    with session() as conn:
        if notes is not None:
            cur = conn.execute(
                "UPDATE dork_results SET finding_status = ?, notes = ? WHERE id = ?",
                (status, notes, dork_result_row_id),
            )
        else:
            cur = conn.execute(
                "UPDATE dork_results SET finding_status = ? WHERE id = ?",
                (status, dork_result_row_id),
            )
        return cur.rowcount > 0


def get_marked_dork_map(analysis_id: int) -> Dict[str, Dict[str, Any]]:
    """Retorna {dork_id: {result_count, status}} para os dorks que o usuário
    já marcou manualmente nessa análise — usado para pré-preencher a tela
    do modo manual com o que já foi conferido."""
    with session() as conn:
        rows = conn.execute(
            "SELECT dork_id, result_count, status FROM dork_results WHERE analysis_id = ?", (analysis_id,)
        ).fetchall()
        return {r["dork_id"]: {"result_count": r["result_count"], "status": r["status"]} for r in rows}


def upsert_manual_dork_result(analysis_id: int, dork: Dict[str, Any], result_count: int) -> None:
    """Insere ou atualiza o resultado marcado manualmente por você para um
    dork específico dentro de uma análise manual — permite corrigir a
    contagem quantas vezes quiser."""
    status = "RESULTS_FOUND" if result_count > 0 else "NO_RESULTS"
    with session() as conn:
        existing = conn.execute(
            "SELECT id FROM dork_results WHERE analysis_id = ? AND dork_id = ?",
            (analysis_id, dork["dork_id"]),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE dork_results SET result_count = ?, status = ? WHERE id = ?",
                (result_count, status, existing["id"]),
            )
        else:
            conn.execute(
                """INSERT INTO dork_results
                   (analysis_id, dork_id, category, severity, query, status, result_count, evidence_json, search_url)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    analysis_id, dork["dork_id"], dork["category"], dork["severity"], dork["query"],
                    status, result_count,
                    json.dumps({"description": dork.get("description", ""), "source": "MANUAL_ENTRY"}, ensure_ascii=False),
                    dork["search_url"],
                ),
            )


def delete_manual_dork_result(analysis_id: int, dork_id: str) -> None:
    with session() as conn:
        conn.execute(
            "DELETE FROM dork_results WHERE analysis_id = ? AND dork_id = ?", (analysis_id, dork_id)
        )


# ---- Evidence ---------------------------------------------------------------

def add_evidence(analysis_id: int, module: str, finding: str, confidence: int,
                  source_kind: str, detail: Dict[str, Any]) -> None:
    with session() as conn:
        conn.execute(
            """INSERT INTO evidence (analysis_id, module, finding, confidence, source_kind, detail_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (analysis_id, module, finding, confidence, source_kind, json.dumps(detail, ensure_ascii=False), time.time()),
        )


def get_evidence(analysis_id: int) -> List[Dict[str, Any]]:
    with session() as conn:
        rows = conn.execute(
            "SELECT * FROM evidence WHERE analysis_id = ? ORDER BY created_at ASC", (analysis_id,)
        ).fetchall()
        return [dict(r) for r in rows]


# ---- Custom dorks -----------------------------------------------------------

def upsert_custom_dork(dork: Dict[str, Any]) -> None:
    with session() as conn:
        conn.execute(
            """INSERT INTO custom_dorks (id, category, name, template, description, severity, tags, type, source, active)
               VALUES (:id, :category, :name, :template, :description, :severity, :tags, :type, :source, :active)
               ON CONFLICT(id) DO UPDATE SET
                 category=excluded.category, name=excluded.name, template=excluded.template,
                 description=excluded.description, severity=excluded.severity, tags=excluded.tags,
                 type=excluded.type, source=excluded.source, active=excluded.active
            """,
            dork,
        )


def list_custom_dorks() -> List[Dict[str, Any]]:
    with session() as conn:
        rows = conn.execute("SELECT * FROM custom_dorks").fetchall()
        return [dict(r) for r in rows]


def delete_custom_dork(dork_id: str) -> None:
    with session() as conn:
        conn.execute("DELETE FROM custom_dorks WHERE id = ?", (dork_id,))


def set_dork_active(dork_id: str, active: bool) -> None:
    with session() as conn:
        conn.execute(
            """INSERT INTO dork_overrides (dork_id, active) VALUES (?, ?)
               ON CONFLICT(dork_id) DO UPDATE SET active = excluded.active""",
            (dork_id, 1 if active else 0),
        )


def get_dork_overrides() -> Dict[str, bool]:
    with session() as conn:
        rows = conn.execute("SELECT dork_id, active FROM dork_overrides").fetchall()
        return {r["dork_id"]: bool(r["active"]) for r in rows}


# ---- Assets ------------------------------------------------------------

def upsert_asset(analysis_id: int, asset_type: str, value: str, source: str,
                  confidence: int = 50, status: str = "UNVERIFIED",
                  metadata: Optional[Dict[str, Any]] = None) -> None:
    """Insere ou funde um ativo — a mesma (analysis_id, type, value) nunca
    vira duas linhas, mesmo se descoberta por fontes diferentes. Ao fundir,
    mantém a maior confiança observada e atualiza `last_seen`; `source`
    acumula as fontes que já viram esse ativo (separadas por vírgula) em
    vez de sobrescrever a anterior — assim dá para saber que um subdomínio
    foi confirmado tanto pelo DNS quanto por um dork, por exemplo."""
    now = time.time()
    metadata = metadata or {}
    with session() as conn:
        existing = conn.execute(
            "SELECT id, source, confidence, metadata_json FROM assets WHERE analysis_id = ? AND type = ? AND value = ?",
            (analysis_id, asset_type, value),
        ).fetchone()
        if existing:
            sources = set(existing["source"].split(",")) if existing["source"] else set()
            sources.add(source)
            merged_confidence = max(existing["confidence"], confidence)
            old_meta = json.loads(existing["metadata_json"]) if existing["metadata_json"] else {}
            old_meta.update(metadata)
            conn.execute(
                """UPDATE assets SET source = ?, confidence = ?, status = ?, last_seen = ?, metadata_json = ?
                   WHERE id = ?""",
                (",".join(sorted(sources)), merged_confidence, status, now, json.dumps(old_meta, ensure_ascii=False), existing["id"]),
            )
        else:
            conn.execute(
                """INSERT INTO assets (analysis_id, type, value, source, confidence, status, first_seen, last_seen, metadata_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (analysis_id, asset_type, value, source, confidence, status, now, now, json.dumps(metadata, ensure_ascii=False)),
            )


def list_assets(analysis_id: int, asset_type: Optional[str] = None) -> List[Dict[str, Any]]:
    with session() as conn:
        query = "SELECT * FROM assets WHERE analysis_id = ?"
        params: List[Any] = [analysis_id]
        if asset_type:
            query += " AND type = ?"
            params.append(asset_type)
        query += " ORDER BY type, value"
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def count_assets_by_type(analysis_id: int) -> Dict[str, int]:
    with session() as conn:
        rows = conn.execute(
            "SELECT type, COUNT(*) as n FROM assets WHERE analysis_id = ? GROUP BY type", (analysis_id,)
        ).fetchall()
        return {r["type"]: r["n"] for r in rows}


# ---- Provider results (Provider Health) ---------------------------------

def add_provider_result(analysis_id: int, provider: str, category: str, status: str,
                         duration_ms: int = 0, error: Optional[str] = None) -> None:
    with session() as conn:
        conn.execute(
            """INSERT INTO provider_results (analysis_id, provider, category, status, duration_ms, error, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (analysis_id, provider, category, status, duration_ms, error, time.time()),
        )


def get_provider_results(analysis_id: int) -> List[Dict[str, Any]]:
    with session() as conn:
        rows = conn.execute(
            "SELECT * FROM provider_results WHERE analysis_id = ? ORDER BY created_at ASC", (analysis_id,)
        ).fetchall()
        return [dict(r) for r in rows]


# ---- Busca global --------------------------------------------------------

def search_analyses(query: str, limit: int = 8) -> List[Dict[str, Any]]:
    with session() as conn:
        rows = conn.execute(
            "SELECT * FROM analyses WHERE target LIKE ? ORDER BY created_at DESC LIMIT ?",
            (f"%{query}%", limit),
        ).fetchall()
        return [dict(r) for r in rows]


def search_assets(query: str, limit: int = 8) -> List[Dict[str, Any]]:
    with session() as conn:
        rows = conn.execute(
            """SELECT assets.*, analyses.target AS analysis_target
               FROM assets JOIN analyses ON assets.analysis_id = analyses.id
               WHERE assets.value LIKE ?
               ORDER BY assets.last_seen DESC LIMIT ?""",
            (f"%{query}%", limit),
        ).fetchall()
        return [dict(r) for r in rows]


def search_findings(query: str, limit: int = 8) -> List[Dict[str, Any]]:
    with session() as conn:
        rows = conn.execute(
            """SELECT dork_results.*, analyses.target AS analysis_target
               FROM dork_results JOIN analyses ON dork_results.analysis_id = analyses.id
               WHERE (dork_results.query LIKE ? OR dork_results.category LIKE ?)
                 AND dork_results.result_count > 0
               ORDER BY dork_results.id DESC LIMIT ?""",
            (f"%{query}%", f"%{query}%", limit),
        ).fetchall()
        return [dict(r) for r in rows]


def compute_coverage(analysis_id: int) -> Dict[str, Any]:
    """Coverage = fração de providers que terminaram com sucesso (OK ou
    NO_RESULT — um resultado vazio ainda é uma execução bem-sucedida do
    provider, diferente de UNAVAILABLE/FAILED/TIMEOUT)."""
    results = get_provider_results(analysis_id)
    if not results:
        return {"percent": 0, "completed": 0, "total": 0, "providers": []}
    completed = sum(1 for r in results if r["status"] in ("OK", "NO_RESULT"))
    return {
        "percent": round(100 * completed / len(results)),
        "completed": completed,
        "total": len(results),
        "providers": results,
    }


# ---- Cache (TTL por categoria) ------------------------------------------

def get_cache_entry(cache_key: str) -> Optional[Dict[str, Any]]:
    with session() as conn:
        row = conn.execute("SELECT * FROM provider_cache WHERE cache_key = ?", (cache_key,)).fetchone()
        return dict(row) if row else None


def set_cache_entry(cache_key: str, category: str, data: Dict[str, Any], ttl_seconds: int) -> None:
    with session() as conn:
        conn.execute(
            """INSERT INTO provider_cache (cache_key, category, data_json, cached_at, ttl_seconds)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(cache_key) DO UPDATE SET
                 category = excluded.category, data_json = excluded.data_json,
                 cached_at = excluded.cached_at, ttl_seconds = excluded.ttl_seconds""",
            (cache_key, category, json.dumps(data, ensure_ascii=False), time.time(), ttl_seconds),
        )


def clear_cache(category: Optional[str] = None) -> int:
    with session() as conn:
        if category:
            cur = conn.execute("DELETE FROM provider_cache WHERE category = ?", (category,))
        else:
            cur = conn.execute("DELETE FROM provider_cache")
        return cur.rowcount


def cache_stats() -> Dict[str, Any]:
    with session() as conn:
        rows = conn.execute(
            "SELECT category, COUNT(*) as n, MIN(cached_at) as oldest, MAX(cached_at) as newest FROM provider_cache GROUP BY category"
        ).fetchall()
        return {r["category"]: {"entries": r["n"], "oldest": r["oldest"], "newest": r["newest"]} for r in rows}

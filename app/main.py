from __future__ import annotations

import logging
import threading
import webbrowser
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse

from . import config, db
from .routers import dorks, export, findings, history, manual, person, search, settings, target

logging.basicConfig(level=logging.INFO, format="%(asctime)s [investigador] %(levelname)s %(message)s")
logger = logging.getLogger("investigador")

app = FastAPI(title="Investigador", description="Plataforma local de OSINT e análise de superfície de exposição.")


@app.middleware("http")
async def block_cross_site_writes(request: Request, call_next):
    """Proteção contra CSRF (DNS rebinding / cross-site requests).

    A API roda em 127.0.0.1 sem autenticação — o que é correto para uma
    ferramenta local mono-usuário. Mas isso significa que QUALQUER página
    web aberta no navegador do usuário poderia disparar um POST para
    http://127.0.0.1:8765/api/target/analyze e iniciar scans, apagar
    histórico ou reconfigurar a ferramenta. O navegador bloquearia a
    LEITURA da resposta (não há CORS liberado), mas a ação em si já teria
    acontecido.

    Duas defesas complementares aqui:
      1. Origin/Referer: requisições que mudam estado só são aceitas se
         vierem da própria interface local (ou sem Origin, como no caso
         de curl/scripts locais legítimos do próprio usuário).
      2. Host header: bloqueia DNS rebinding — um domínio que resolve
         para 127.0.0.1 não consegue falar com a API, porque o header
         Host viria como o domínio do atacante, não como localhost.
    """
    host_header = (request.headers.get("host") or "").split(":")[0].lower()
    allowed_hosts = {"127.0.0.1", "localhost", "[::1]", "::1", ""}
    if host_header not in allowed_hosts:
        return JSONResponse(
            status_code=400,
            content={"detail": "Host header inválido — o Investigador só aceita requisições endereçadas a localhost (proteção contra DNS rebinding)."},
        )

    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        origin = request.headers.get("origin")
        if origin:
            try:
                origin_host = urlparse(origin).hostname or ""
            except ValueError:
                origin_host = ""
            if origin_host.lower() not in {"127.0.0.1", "localhost", "::1"}:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Requisição cross-site bloqueada. Operações que alteram dados só podem partir da própria interface local do Investigador."},
                )

    return await call_next(request)


app.include_router(target.router)
app.include_router(dorks.router)
app.include_router(manual.router)
app.include_router(findings.router)
app.include_router(search.router)
app.include_router(history.router)
app.include_router(settings.router)
app.include_router(person.router)
app.include_router(export.router)


@app.on_event("startup")
async def on_startup():
    config.ensure_dirs()
    db.init_db()
    logger.info("Investigador iniciado. Dados em: %s", config.DATA_DIR)


@app.get("/api/health")
async def health():
    return {"status": "ok", "app": "investigador"}


static_dir = config.STATIC_DIR
if static_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(static_dir)), name="assets")


@app.get("/")
async def index():
    index_file = static_dir / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {"detail": "Frontend não encontrado. Verifique a instalação."}


def open_browser_when_ready(url: str, delay: float = 1.2) -> None:
    def _open():
        webbrowser.open(url)
    threading.Timer(delay, _open).start()

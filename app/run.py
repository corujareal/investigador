#!/usr/bin/env python3
"""
Ponto de entrada do Investigador.

Responsável por:
  - ler/gravar as configurações (porta, tema etc.);
  - subir o servidor Uvicorn em 127.0.0.1;
  - abrir automaticamente o navegador padrão apontando para a interface;
  - permitir alterar a porta via argumento de linha de comando.

Este arquivo é chamado pelo launcher `bin/investigador` — o usuário nunca
precisa rodar `python3 run.py` manualmente.
"""
from __future__ import annotations

import argparse
import socket
import sys
import webbrowser
from contextlib import closing
from pathlib import Path

# Garante que o pacote `app` seja encontrado não importa como este arquivo
# for chamado: `python3 -m app.run` (recomendado), `python3 app/run.py`
# (a partir da raiz do projeto) ou até `python3 run.py` de dentro da própria
# pasta app/ — os três formatos passam a funcionar.
_THIS_DIR = Path(__file__).resolve().parent          # .../investigador/app
_PROJECT_ROOT = _THIS_DIR.parent                      # .../investigador
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import uvicorn

from app import config


def _port_is_free(host: str, port: int) -> bool:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        return sock.connect_ex((host, port)) != 0


def _find_free_port(host: str, preferred: int) -> int:
    if _port_is_free(host, preferred):
        return preferred
    for candidate in range(preferred + 1, preferred + 50):
        if _port_is_free(host, candidate):
            return candidate
    raise RuntimeError("Não foi possível encontrar uma porta livre para o Investigador.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="investigador", description="Plataforma local de OSINT.")
    parser.add_argument("--port", type=int, default=None, help="Porta local a utilizar (padrão: configurada ou 8765).")
    parser.add_argument("--host", type=str, default=None, help="Host de bind (padrão: 127.0.0.1).")
    parser.add_argument("--no-browser", action="store_true", help="Não abrir o navegador automaticamente.")
    args = parser.parse_args()

    settings = config.load_settings()
    host = args.host or settings.get("host", "127.0.0.1")
    preferred_port = args.port or settings.get("port", 8765)

    try:
        port = _find_free_port(host, preferred_port)
    except RuntimeError as exc:
        print(f"[investigador] {exc}", file=sys.stderr)
        sys.exit(1)

    if port != preferred_port:
        print(f"[investigador] Porta {preferred_port} ocupada — usando {port} nesta execução.")

    url = f"http://{host}:{port}"
    print(f"[investigador] Servindo em {url}")
    print("[investigador] Pressione Ctrl+C para encerrar.")

    should_open = settings.get("open_browser", True) and not args.no_browser
    if should_open:
        import threading
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()

    uvicorn.run("app.main:app", host=host, port=port, log_level="info", reload=False)


if __name__ == "__main__":
    main()

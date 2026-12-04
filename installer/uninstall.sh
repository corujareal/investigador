#!/usr/bin/env bash
# Remove o Investigador: código instalado, launcher e (opcionalmente) dados.
set -euo pipefail

CODE_DIR="$HOME/.local/share/investigador/opt"
DATA_DIR="$HOME/.local/share/investigador/data"

IS_TERMUX=false
if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux" ]; then IS_TERMUX=true; fi

if $IS_TERMUX; then
    BIN_DIR="${PREFIX:-/data/data/com.termux/files/usr}/bin"
else
    BIN_DIR="$HOME/.local/bin"
fi

rm -f "$BIN_DIR/investigador"
rm -rf "$CODE_DIR"
echo "[investigador] Código e launcher removidos."

read -r -p "Remover também os dados salvos (histórico, configurações) em $DATA_DIR? [s/N] " resp
if [[ "$resp" =~ ^[sS]$ ]]; then
    rm -rf "$DATA_DIR"
    echo "[investigador] Dados removidos."
else
    echo "[investigador] Dados mantidos em $DATA_DIR."
fi

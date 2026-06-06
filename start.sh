#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

if [ ! -d venv ]; then
    echo "Ambiente virtual não encontrado. Execute ./install.sh primeiro."
    exit 1
fi

source venv/bin/activate
export FLASK_RUN_HOST="${FLASK_RUN_HOST:-0.0.0.0}"
export FLASK_RUN_PORT="${FLASK_RUN_PORT:-5020}"

echo "Iniciando Análise Vuln Interna em http://${FLASK_RUN_HOST}:${FLASK_RUN_PORT}"
exec python -u app.py

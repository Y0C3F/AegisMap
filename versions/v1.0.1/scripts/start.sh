#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${1:-8085}"
echo "Starting NetMapper v1.0.1 on http://0.0.0.0:${PORT}"
uvicorn backend.app.main:app --host 0.0.0.0 --port "$PORT" --reload

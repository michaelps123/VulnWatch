#!/bin/bash
set -eu
cd "$(dirname "$0")/app"
umask 077
if [ ! -x .venv/bin/python ] || ! cmp -s <(cat bootstrap.lock ubuntu.lock) .venv/installed.lock || ! .venv/bin/python -c 'import streamlit,plotly,numpy,pandas' 2>/dev/null; then
  bash ../install.sh
fi
export VULNWATCH_MANAGED=1
if [[ ${1:-} == check ]]; then exec .venv/bin/python smoke.py; fi
echo "Open http://127.0.0.1:8537/ if your browser does not open. Keep this terminal open. Press Ctrl+C here to stop."
exec .venv/bin/python launch.py

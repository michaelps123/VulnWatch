#!/bin/bash
set -eu
umask 077
cd "$(dirname "$0")"
if ! command -v python3.14 >/dev/null; then
  echo 'This beta needs Python 3.14. On Ubuntu 26.04, see START-HERE.txt for installation help.'
  exit 1
fi
echo 'Setting up VulnWatch Trends Beta 2. First launch needs internet access.'
if [ ! -x .venv/bin/python ] || ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
  python3.14 -m venv .venv || { echo 'Install python3.14-venv and run bash run.sh again.'; exit 1; }
fi
echo 'Downloading and checking the dashboard software. This may take several minutes.'
.venv/bin/python -m pip install --disable-pip-version-check --quiet -r requirements.lock || {
  echo 'Setup paused. Check your network and available disk space, then retry bash run.sh.'
  exit 1
}
.venv/bin/python -m pip check
.venv/bin/python -c 'import streamlit,pandas,numpy,plotly'
cp requirements.lock .venv/installed.lock
echo 'Setup complete.'

#!/bin/bash
set -eu
umask 077
cd "$(dirname "$0")/app"
if ! command -v python3.14 >/dev/null; then
  echo 'v1.0 needs Python 3.14. On Ubuntu 26.04, see README.md for installation help.'
  exit 1
fi
echo 'Setting up VulnWatch Trends v1.0. First launch needs internet access.'
if [ ! -x .venv/bin/python ] || ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
  python3.14 -m venv .venv || { echo 'Install python3.14-venv and run bash run.sh again.'; exit 1; }
fi
echo 'Downloading and checking the dashboard software. This may take several minutes.'
for lock in bootstrap.lock ubuntu.lock; do
.venv/bin/python -m pip --isolated install --disable-pip-version-check --only-binary=:all: --require-hashes --quiet -r "$lock" || {
  echo 'Setup paused. Check your network and available disk space, then retry bash run.sh.'
  exit 1
}
done
.venv/bin/python -m pip check
.venv/bin/python -c 'import streamlit,pandas,numpy,plotly'
cat bootstrap.lock ubuntu.lock > .venv/installed.lock
echo 'Setup complete.'

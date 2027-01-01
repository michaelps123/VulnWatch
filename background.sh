#!/bin/bash
set -eu
cd "$(dirname "$0")/app"
unit=vulnwatch-v1.0
case "${1:-start}" in
start)
  if ! systemctl --user is-active --quiet "$unit"; then
    if [[ ! -x .venv/bin/python ]]; then bash ../install.sh; fi
    if ! systemctl --user cat "$unit" >/dev/null 2>&1; then
      echo "Enable Automatic Startup in the dashboard first, or run bash run.sh."
      exit 1
    fi
    systemctl --user start "$unit"
  fi
  echo "Open http://127.0.0.1:8537/ after startup"
  ;;
status) systemctl --user status "$unit" --no-pager ;;
stop) systemctl --user stop "$unit" ;;
*) echo "Usage: bash background.sh [start|status|stop]" >&2; exit 2 ;;
esac

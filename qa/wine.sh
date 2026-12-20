#!/bin/bash
export XDG_RUNTIME_DIR="$PWD/qa/runtime"
export WINEPREFIX="$PWD/qa/wine-prefix" WINEDEBUG=-all WINEDLLOVERRIDES="ucrtbase=n,b;mscoree,mshtml,winedbg=" PYTHONUTF8=1
exec wine64 "$@"

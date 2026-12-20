#!/bin/bash
export PYTHONUTF8=1
exec bash qa/wine.sh qa/win/python.exe -X utf8 "$@"

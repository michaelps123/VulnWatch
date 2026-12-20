@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || goto failed
set "PYTHONUTF8=1"
set "PYTHONNOUSERSITE=1"
set "PYTHONHOME="
set "PYTHONPATH="
set "PYLAUNCHER_ALLOW_INSTALL="
set "PYTHON_MANAGER_AUTOMATIC_INSTALL=false"
title VulnWatch Trends - Beta 2
echo VulnWatch Trends 0.27 - Windows Beta 2
if not exist "windows_start.py" goto extract
if not exist "requirements.lock" goto extract
if exist "%LOCALAPPDATA%\VulnWatchTrends\Beta2\venv\Scripts\python.exe" (
  "%LOCALAPPDATA%\VulnWatchTrends\Beta2\venv\Scripts\python.exe" -I -X utf8 -c "import sys;sys.exit(sys.version_info[:2]!=(3,14))" >nul 2>&1
  if not errorlevel 1 goto existing
)
if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" goto userpython
where.exe py.exe >nul 2>&1
if errorlevel 1 goto plain
py -3.14 -I -X utf8 -c "import sys;sys.exit(sys.version_info[:2]!=(3,14))" >nul 2>&1
if not errorlevel 1 goto pylauncher
:plain
where.exe python.exe >nul 2>&1
if errorlevel 1 goto missing
python -I -X utf8 -c "import sys;sys.exit(sys.version_info[:2]!=(3,14))" >nul 2>&1
if errorlevel 1 goto missing
python -I -X utf8 windows_start.py
goto result
:existing
"%LOCALAPPDATA%\VulnWatchTrends\Beta2\venv\Scripts\python.exe" -I -X utf8 windows_start.py
goto result
:userpython
"%LOCALAPPDATA%\Programs\Python\Python314\python.exe" -I -X utf8 windows_start.py
goto result
:pylauncher
py -3.14 -I -X utf8 windows_start.py
:result
if errorlevel 1 goto failed
exit /b 0
:missing
echo Python 3.14 for Windows x64 is required.
echo Install Python for your user account from https://www.python.org/downloads/windows/
echo Keep pip and venv enabled. Then run this launcher again.
goto failed
:extract
echo Right-click the ZIP and choose Extract All before starting VulnWatch.
:failed
echo See START-HERE.txt for help. No administrator access or WSL is required.
pause
exit /b 1

@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv || exit /b 1
)
.venv\Scripts\python.exe -m pip install --disable-pip-version-check --only-binary=:all: -r requirements.txt || exit /b 1
.venv\Scripts\python.exe -m pip check || exit /b 1
.venv\Scripts\python.exe -m vault portal %*

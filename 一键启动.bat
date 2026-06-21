@echo off
cd /d "%~dp0"
title Agent API Guard Local
echo ========================================
echo Agent API Guard Local
echo ========================================
echo Installing/checking dependencies. Please wait...
python -m pip install -e .[dev]
if errorlevel 1 (
  echo.
  echo Dependency installation failed.
  echo Please install Python 3.11+ and make sure python is available in PATH.
  pause
  exit /b 1
)
echo.
echo Starting local Web UI: http://127.0.0.1:8787
echo If the browser does not open automatically, copy the URL above.
start "" http://127.0.0.1:8787
python -m uvicorn app.main:app --host 127.0.0.1 --port 8787
pause

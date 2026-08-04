@echo off
cd /d "%~dp0"
title Install Agent API Guard MCP
echo ========================================
echo Install Agent API Guard MCP for Claude Code
echo ========================================
echo Installing/checking dependencies in the project virtual environment...
if not exist ".venv\Scripts\python.exe" (
  where py >nul 2>nul
  if errorlevel 1 (
    echo Please run 一键启动.bat once to create the Python environment.
    pause
    exit /b 1
  )
  py -3 -m venv .venv
)
".venv\Scripts\python.exe" -m pip install -e .[dev]
if errorlevel 1 (
  echo Dependency installation failed. Please install Python 3.11+ first.
  pause
  exit /b 1
)
where claude >nul 2>nul
if errorlevel 1 (
  echo Claude Code CLI was not found in PATH.
  echo You can still use the Web UI with 一键启动.bat.
  pause
  exit /b 1
)
echo Adding MCP server to Claude Code...
claude mcp add agent-api-guard -- "%CD%\.venv\Scripts\python.exe" -m agent_api_guard.mcp_server
if errorlevel 1 (
  echo Failed to add MCP server automatically.
  echo You can manually add the project .venv Python with: -m agent_api_guard.mcp_server
  pause
  exit /b 1
)
echo.
echo Done. Restart Claude Code, then use the guarded_api_request tool for third-party APIs.
pause

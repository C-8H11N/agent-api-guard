@echo off
cd /d "%~dp0"
echo Testing Agent API Guard MCP server...
if not exist ".venv\Scripts\python.exe" (
  echo Please run 一键启动.bat first.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\test-mcp.ps1"
pause

@echo off
cd /d "%~dp0"
title Uninstall Agent API Guard MCP
echo ========================================
echo Uninstall Agent API Guard MCP from Claude Code
echo ========================================
where claude >nul 2>nul
if errorlevel 1 (
  echo Claude Code CLI was not found in PATH.
  echo Please remove the MCP server manually from Claude Code settings.
  pause
  exit /b 1
)
echo Removing MCP server: agent-api-guard
claude mcp remove agent-api-guard
if errorlevel 1 (
  echo.
  echo Remove command failed. Trying delete command...
  claude mcp delete agent-api-guard
)
if errorlevel 1 (
  echo.
  echo Automatic uninstall failed.
  echo Please run one of these commands manually:
  echo   claude mcp remove agent-api-guard
  echo   claude mcp delete agent-api-guard
  pause
  exit /b 1
)
echo.
echo Done. Please restart Claude Code.
pause

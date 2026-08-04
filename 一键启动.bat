@echo off
cd /d "%~dp0"
title Agent API Guard v0.3 Local
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1"

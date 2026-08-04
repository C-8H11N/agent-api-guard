$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$python = Join-Path (Get-Location) ".venv\Scripts\python.exe"
$messages = @(
    (@{ jsonrpc = "2.0"; id = 1; method = "initialize"; params = @{} } | ConvertTo-Json -Compress),
    (@{ jsonrpc = "2.0"; id = 2; method = "tools/list"; params = @{} } | ConvertTo-Json -Compress)
)
$output = ($messages -join "`n") | & $python -m agent_api_guard.mcp_server
if ($LASTEXITCODE -ne 0) { throw "MCP server test failed" }
$output

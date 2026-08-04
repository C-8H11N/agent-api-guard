Set-Location $PSScriptRoot
Write-Host "========================================"
Write-Host "Agent API Guard v0.3 本地版"
Write-Host "========================================"
Write-Host "正在检查隔离的 Python 环境..."
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython)) {
    $pythonCommand = Get-Command py -ErrorAction SilentlyContinue
    if ($pythonCommand) {
        & py -3 -m venv .venv
    } else {
        $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
        if (-not $pythonCommand) {
            Write-Host "未找到 Python 3.11+。请先安装 Python，再重新运行。"
            Read-Host "按回车退出"
            exit 1
        }
        & python -m venv .venv
    }
}
Write-Host "正在安装/检查项目依赖，请稍等..."
& $venvPython -m pip install -e .[dev]
if ($LASTEXITCODE -ne 0) {
    Write-Host "依赖安装失败。请检查网络连接和 Python 版本。"
    Read-Host "按回车退出"
    exit 1
}
Write-Host "启动本地 WebUI: http://127.0.0.1:8790"
Start-Process "http://127.0.0.1:8790"
& $venvPython -m uvicorn app.main:app --host 127.0.0.1 --port 8790

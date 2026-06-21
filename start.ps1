Set-Location $PSScriptRoot
Write-Host "========================================"
Write-Host "Agent API Guard 本地版"
Write-Host "========================================"
Write-Host "正在安装/检查依赖，请稍等..."
python -m pip install -e .[dev]
if ($LASTEXITCODE -ne 0) {
    Write-Host "依赖安装失败。请确认已经安装 Python 3.11+，并且 python 命令可用。"
    Read-Host "按回车退出"
    exit 1
}
Write-Host "启动本地 WebUI: http://127.0.0.1:8787"
Start-Process "http://127.0.0.1:8787"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8787

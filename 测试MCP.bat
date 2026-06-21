@echo off
cd /d "%~dp0"
echo Testing Agent API Guard MCP server...
python - <<PY
import json, subprocess, sys
p = subprocess.Popen([sys.executable, '-m', 'agent_api_guard.mcp_server'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding='utf-8')
p.stdin.write(json.dumps({'jsonrpc':'2.0','id':1,'method':'initialize','params':{}}, ensure_ascii=False) + '\n')
p.stdin.write(json.dumps({'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}}, ensure_ascii=False) + '\n')
p.stdin.flush()
print(p.stdout.readline().strip())
print(p.stdout.readline().strip())
p.kill()
PY
pause

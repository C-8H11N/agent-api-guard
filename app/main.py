from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import httpx
import yaml
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from agent_api_guard.normalize import parse_maybe_json
from agent_api_guard.agent import AgentRequest, investigate
from agent_api_guard.openapi_audit import audit_openapi
from agent_api_guard.policy import ActionRequest, evaluate_action
from agent_api_guard.proxy import ProxyRequest, guarded_request
from agent_api_guard.scanner import Guard

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"

guard = Guard()
app = FastAPI(title="Agent API Guard", version="0.3.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class TextScanRequest(BaseModel):
    text: str


MAX_UPLOAD_BYTES = 5 * 1024 * 1024


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health() -> dict[str, bool]:
    return {"ok": True}


@app.post("/api/scan/text")
def scan_text(request: TextScanRequest) -> dict[str, Any]:
    return guard.scan_text(request.text).model_dump(mode="json")


@app.post("/api/scan/mcp")
def scan_mcp(payload: Any) -> dict[str, Any]:
    return guard.scan_mcp_message(payload).model_dump(mode="json")


@app.post("/api/scan/file")
async def scan_file(file: UploadFile = File(...)) -> dict[str, Any]:
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds the 5 MiB safety limit")
    text = raw.decode("utf-8", errors="replace")
    payload, parsed = parse_maybe_json(text)
    result = guard.scan_mcp_message(payload) if parsed else guard.scan_text(text)
    return result.model_dump(mode="json")


@app.post("/api/audit/openapi")
async def audit_openapi_file(file: UploadFile = File(...)) -> dict[str, Any]:
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=400, detail="Uploaded OpenAPI file is empty")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds the 5 MiB safety limit")
    text = raw.decode("utf-8", errors="replace")
    try:
        payload, parsed = parse_maybe_json(text)
        if not parsed:
            payload = yaml.safe_load(text)
    except (ValueError, json.JSONDecodeError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=400, detail=f"OpenAPI document could not be parsed: {exc}") from exc
    return audit_openapi(payload).model_dump(mode="json")


@app.post("/api/policy/evaluate")
def policy_evaluate(request: ActionRequest) -> dict[str, Any]:
    return evaluate_action(request).model_dump(mode="json")


@app.post("/api/agent/investigate")
async def agent_investigate(request: AgentRequest) -> dict[str, Any]:
    try:
        return (await investigate(request)).model_dump(mode="json")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="Model request timed out") from exc
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=502, detail=f"Model provider returned HTTP {exc.response.status_code}") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Model provider request failed") from exc


@app.post("/api/proxy/request")
async def proxy_request(request: ProxyRequest) -> dict[str, Any]:
    try:
        return await guarded_request(request, guard)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="Upstream request timed out") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Upstream request failed: {exc}") from exc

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
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from agent_api_guard.normalize import parse_maybe_json
from agent_api_guard.proxy import ProxyRequest, guarded_request
from agent_api_guard.scanner import Guard

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"

guard = Guard()
app = FastAPI(title="Agent API Guard", version="0.1.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class TextScanRequest(BaseModel):
    text: str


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
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    text = raw.decode("utf-8", errors="replace")
    payload, parsed = parse_maybe_json(text)
    result = guard.scan_mcp_message(payload) if parsed else guard.scan_text(text)
    return result.model_dump(mode="json")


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

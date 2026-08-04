from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from pydantic import ValidationError

from agent_api_guard.proxy import ProxyRequest, guarded_request
from agent_api_guard.openapi_audit import audit_openapi
from agent_api_guard.policy import ActionRequest, evaluate_action
from agent_api_guard.scanner import Guard

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "agent-api-guard", "version": "0.3.0"}

guard = Guard()


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
            response = asyncio.run(handle_message(message))
            if response is not None:
                _send(response)
        except Exception as exc:  # keep the stdio server alive for the next request
            _send({"jsonrpc": "2.0", "id": _message_id(line), "error": {"code": -32603, "message": str(exc)}})


async def handle_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    request_id = message.get("id")

    if method == "initialize":
        return _result(
            request_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        )
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        return _result(request_id, {"tools": _tools()})
    if method == "tools/call":
        params = message.get("params") or {}
        return await _call_tool(request_id, params)

    if request_id is None:
        return None
    return _error(request_id, -32601, f"Unknown method: {method}")


async def _call_tool(request_id: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = params.get("name")
    args = params.get("arguments") or {}

    if name == "guarded_api_request":
        try:
            proxy_request = ProxyRequest(**args)
            result = await guarded_request(proxy_request, guard)
            return _text_result(request_id, result)
        except ValidationError as exc:
            return _error(request_id, -32602, exc.errors())
        except Exception as exc:
            return _text_result(request_id, {"ok": False, "blocked": True, "error": str(exc)}, is_error=True)

    if name == "guard_scan_text":
        text = str(args.get("text", ""))
        result = guard.scan_text(text).model_dump(mode="json")
        return _text_result(request_id, result)

    if name == "guard_scan_json":
        payload = args.get("payload")
        result = guard.scan_json(payload).model_dump(mode="json")
        return _text_result(request_id, result)

    if name == "guard_audit_openapi":
        result = audit_openapi(args.get("spec")).model_dump(mode="json")
        return _text_result(request_id, result)

    if name == "guard_evaluate_action":
        try:
            result = evaluate_action(ActionRequest(**args)).model_dump(mode="json")
            return _text_result(request_id, result)
        except ValidationError as exc:
            return _error(request_id, -32602, exc.errors())

    return _error(request_id, -32602, f"Unknown tool: {name}")


def _tools() -> list[dict[str, Any]]:
    return [
        {
            "name": "guarded_api_request",
            "description": "Request a third-party HTTP API through Agent API Guard. Use this instead of direct API calls when fetching untrusted external data for an agent. The response is scanned and blocked or sanitized before use.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Third-party http/https API URL. Localhost and private IPs are blocked by default."},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"], "default": "GET"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Optional request headers, such as Authorization."},
                    "params": {"type": "object", "description": "Optional query parameters."},
                    "body": {"type": "string", "description": "Optional raw request body."},
                    "json_body": {"description": "Optional JSON request body."},
                    "return_mode": {"type": "string", "enum": ["sanitized", "raw"], "default": "sanitized"},
                    "user_confirmed": {"type": "boolean", "default": False, "description": "Set true only after the user explicitly confirms this exact state-changing request."},
                    "confirmation_token": {"type": "string", "description": "Action-bound token returned by guard_evaluate_action after policy preflight."},
                },
                "required": ["url"],
                "additionalProperties": False,
            },
        },
        {
            "name": "guard_audit_openapi",
            "description": "Audit an OpenAPI or Swagger document for missing authentication, insecure servers, weak schemas, and state-changing operations.",
            "inputSchema": {"type": "object", "properties": {"spec": {"type": "object"}}, "required": ["spec"], "additionalProperties": False},
        },
        {
            "name": "guard_evaluate_action",
            "description": "Evaluate whether an API or tool action is read-only, blocked, or requires explicit human confirmation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]},
                    "target": {"type": "string"},
                    "user_confirmed": {"type": "boolean", "default": False},
                    "confirmation_token": {"type": "string"},
                },
                "required": ["name"],
                "additionalProperties": False
            }
        },
        {
            "name": "guard_scan_text",
            "description": "Scan untrusted text locally for prompt injection, tool injection, secrets, malicious code, and risky URLs.",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "guard_scan_json",
            "description": "Scan an untrusted JSON-like object locally, preserving JSON locations in findings.",
            "inputSchema": {
                "type": "object",
                "properties": {"payload": {"description": "Any JSON-compatible payload."}},
                "required": ["payload"],
                "additionalProperties": False,
            },
        },
    ]


def _text_result(request_id: Any, data: Any, is_error: bool = False) -> dict[str, Any]:
    return _result(
        request_id,
        {
            "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}],
            "isError": is_error,
        },
    )


def _result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _send(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _message_id(raw_line: str) -> Any:
    try:
        parsed = json.loads(raw_line)
        return parsed.get("id")
    except Exception:
        return None


if __name__ == "__main__":
    main()

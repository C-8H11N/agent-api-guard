from __future__ import annotations

import ipaddress
import socket
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

from agent_api_guard.normalize import parse_maybe_json
from agent_api_guard.policy import ActionRequest, evaluate_action
from agent_api_guard.scanner import Guard

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
TIMEOUT_SECONDS = 10.0
MAX_REQUEST_BODY_BYTES = 1024 * 1024
BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "0.0.0.0", "169.254.169.254"}
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}


class ProxyRequest(BaseModel):
    url: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, Any] = Field(default_factory=dict)
    body: str | None = None
    json_body: Any | None = None
    return_mode: Literal["sanitized", "raw"] = "sanitized"
    user_confirmed: bool = False
    confirmation_token: str | None = Field(default=None, max_length=128)


async def guarded_request(request: ProxyRequest, guard: Guard) -> dict[str, Any]:
    _validate_url(request.url)
    decision = evaluate_action(ActionRequest(name="guarded_api_request", method=request.method, target=request.url, user_confirmed=request.user_confirmed, confirmation_token=request.confirmation_token))
    if not decision.allowed:
        raise ValueError("This state-changing request requires explicit human confirmation")
    _validate_request_size(request)
    headers = _safe_headers(request.headers)
    async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS, follow_redirects=False) as client:
        response = await client.request(
            request.method,
            request.url,
            headers=headers,
            params=request.params,
            content=request.body.encode("utf-8") if request.body is not None else None,
            json=request.json_body,
        )
    content = response.content[:MAX_RESPONSE_BYTES]
    truncated = len(response.content) > MAX_RESPONSE_BYTES
    text = content.decode(response.encoding or "utf-8", errors="replace")
    payload, parsed = parse_maybe_json(text)
    scan = guard.scan_json(payload) if parsed else guard.scan_text(text)
    safe_response = scan.sanitized if request.return_mode == "sanitized" else payload
    if scan.blocked:
        safe_response = None
    return {
        "ok": not scan.blocked,
        "blocked": scan.blocked,
        "upstream_status": response.status_code,
        "upstream_content_type": response.headers.get("content-type"),
        "truncated": truncated,
        "risk_score": scan.risk_score,
        "response": safe_response,
        "scan_result": scan.model_dump(mode="json"),
        "policy_decision": decision.model_dump(mode="json"),
    }


def _safe_headers(headers: dict[str, str]) -> dict[str, str]:
    return {key: value for key, value in headers.items() if key.lower() not in HOP_BY_HOP_HEADERS}


def _validate_request_size(request: ProxyRequest) -> None:
    body_size = len(request.body.encode("utf-8")) if request.body is not None else 0
    if request.json_body is not None:
        import json
        body_size += len(json.dumps(request.json_body, ensure_ascii=False).encode("utf-8"))
    if body_size > MAX_REQUEST_BODY_BYTES:
        raise ValueError("Request body exceeds the 1 MiB safety limit")


def _validate_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are allowed")
    if not parsed.hostname:
        raise ValueError("URL must include a hostname")
    host = parsed.hostname.strip("[]").lower()
    if host in BLOCKED_HOSTS:
        raise ValueError(f"Blocked unsafe host: {host}")
    _validate_ip_or_dns(host)


def _validate_ip_or_dns(host: str) -> None:
    try:
        _reject_ip(ipaddress.ip_address(host), host)
        return
    except ValueError as exc:
        if "Blocked unsafe IP" in str(exc):
            raise
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve host: {host}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        _reject_ip(ip, host)


def _reject_ip(ip: ipaddress._BaseAddress, host: str) -> None:
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise ValueError(f"Blocked unsafe IP for host {host}: {ip}")

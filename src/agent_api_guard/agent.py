from __future__ import annotations

import os
import re
from typing import Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

from agent_api_guard.models import Finding


PROVIDERS = {
    "openai": ("https://api.openai.com/v1", "gpt-4.1-mini", "OPENAI_API_KEY"),
    "deepseek": ("https://api.deepseek.com/v1", "deepseek-chat", "DEEPSEEK_API_KEY"),
    "qwen": ("https://dashscope.aliyuncs.com/compatible-mode/v1", "qwen-plus", "QWEN_API_KEY"),
    "kimi": ("https://api.moonshot.cn/v1", "moonshot-v1-8k", "KIMI_API_KEY"),
    "custom": ("", "", ""),
}
CITATION_PATTERN = re.compile(r"\[R#([A-Z0-9_-]+)\]", re.IGNORECASE)


class AgentConfig(BaseModel):
    api_key: str = Field(default="", max_length=512)
    base_url: str = Field(default="", max_length=2048)
    model: str = Field(default="", max_length=200)


class AgentMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=12000)


class AgentRequest(BaseModel):
    provider: Literal["openai", "deepseek", "qwen", "kimi", "custom"] = "openai"
    findings: list[Finding] = Field(max_length=500)
    question: str = Field(min_length=1, max_length=4000)
    history: list[AgentMessage] = Field(default_factory=list, max_length=12)
    language: Literal["zh", "en"] = "zh"
    config: AgentConfig = Field(default_factory=AgentConfig)


class AgentResponse(BaseModel):
    analysis: str
    citations_valid: bool
    invalid_citations: list[str]
    evidence_count: int
    read_only: bool = True


async def investigate(request: AgentRequest) -> AgentResponse:
    default_url, default_model, env_name = PROVIDERS[request.provider]
    base_url = (request.config.base_url or default_url).rstrip("/")
    model = request.config.model or default_model
    api_key = request.config.api_key or (os.environ.get(env_name, "") if env_name else "")
    if not base_url or not model:
        raise ValueError("Base URL and model are required")
    _validate_base_url(base_url)
    if not api_key and not _is_local_url(base_url):
        raise ValueError("API key is required for remote model providers")

    selected = sorted(request.findings, key=lambda finding: (_severity_rank(finding.severity.value), finding.confidence), reverse=True)[:40]
    evidence = "\n".join(
        f"[R#{item.id}] severity={item.severity.value}; category={item.category.value}; title={item.title}; location={item.location or '$'}; evidence={item.evidence or 'n/a'}; remediation={item.remediation or 'n/a'}"
        for item in selected
    )
    language_instruction = "Respond in Simplified Chinese." if request.language == "zh" else "Respond in English."
    system = (
        "You are a defensive API and AI-agent security analyst. Use only the supplied structured findings. "
        "Do not execute tools, request URLs, produce exploitation steps, or claim facts absent from evidence. "
        "Separate confirmed facts from inference. Every security claim must cite one or more real rule IDs using [R#RULE_ID]. "
        f"{language_instruction}"
    )
    messages = [{"role": "system", "content": system}, *[message.model_dump() for message in request.history[-8:]], {"role": "user", "content": f"Question: {request.question}\n\nStructured findings:\n{evidence or 'No findings.'}"}]
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.post(f"{base_url}/chat/completions", headers=headers, json={"model": model, "messages": messages, "temperature": 0.1})
        response.raise_for_status()
    payload = response.json()
    try:
        analysis = str(payload["choices"][0]["message"]["content"])
    except (KeyError, IndexError, TypeError) as exc:
        raise ValueError("Model response did not contain assistant content") from exc
    valid_ids = {finding.id.upper() for finding in request.findings}
    invalid = sorted({f"[R#{match.group(1)}]" for match in CITATION_PATTERN.finditer(analysis) if match.group(1).upper() not in valid_ids})
    return AgentResponse(analysis=analysis, citations_valid=not invalid, invalid_citations=invalid, evidence_count=len(selected))


def _validate_base_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and _is_local_url(url):
        return
    raise ValueError("Remote model endpoints must use HTTPS; HTTP is allowed only for localhost")


def _is_local_url(url: str) -> bool:
    return (urlparse(url).hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}


def _severity_rank(severity: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(severity, 0)

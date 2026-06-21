from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any


URL_RE = re.compile(r"https?://[^\s\]>)\"'}]+", re.IGNORECASE)
CODE_BLOCK_RE = re.compile(r"```(?P<lang>[\w+-]*)\n(?P<code>.*?)```", re.DOTALL)


@dataclass(frozen=True)
class TextChunk:
    text: str
    location: str = "$"
    kind: str = "text"


@dataclass(frozen=True)
class URLRef:
    url: str
    location: str = "$"


@dataclass(frozen=True)
class CodeBlock:
    code: str
    language: str = ""
    location: str = "$"


@dataclass
class NormalizedInput:
    raw: Any
    parsed_json: bool
    text_chunks: list[TextChunk] = field(default_factory=list)
    urls: list[URLRef] = field(default_factory=list)
    code_blocks: list[CodeBlock] = field(default_factory=list)


def parse_maybe_json(value: Any) -> tuple[Any, bool]:
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        stripped = value.strip()
        if stripped and stripped[0] in "[{":
            try:
                return json.loads(stripped), True
            except json.JSONDecodeError:
                return value, False
    return value, isinstance(value, (dict, list))


def normalize(value: Any) -> NormalizedInput:
    raw, parsed = parse_maybe_json(value)
    result = NormalizedInput(raw=raw, parsed_json=parsed)
    if isinstance(raw, (dict, list)):
        _walk_json(raw, "$", result)
    else:
        text = str(raw)
        result.text_chunks.append(TextChunk(text=text, location="$", kind="text"))
        _extract_from_text(text, "$", result)
    return result


def _walk_json(value: Any, path: str, result: NormalizedInput) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if _safe_key(key) else f"{path}[{key!r}]"
            _walk_json(child, child_path, result)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _walk_json(child, f"{path}[{index}]", result)
    elif isinstance(value, str):
        result.text_chunks.append(TextChunk(text=value, location=path, kind="json_string"))
        _extract_from_text(value, path, result)
    elif value is not None:
        text = str(value)
        result.text_chunks.append(TextChunk(text=text, location=path, kind="json_scalar"))


def _extract_from_text(text: str, location: str, result: NormalizedInput) -> None:
    for match in URL_RE.finditer(text):
        result.urls.append(URLRef(url=match.group(0), location=location))
    for match in CODE_BLOCK_RE.finditer(text):
        result.code_blocks.append(
            CodeBlock(
                code=match.group("code"),
                language=match.group("lang") or "",
                location=location,
            )
        )


def _safe_key(key: Any) -> bool:
    return isinstance(key, str) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key) is not None


def raw_to_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)

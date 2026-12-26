"""Safe JSON extraction utilities for untrusted LLM responses."""

from __future__ import annotations

import json
import re
from typing import Any

from app.core.exceptions import ProviderError

_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)


def _strip_think_tags(text: str) -> str:
    """Remove reasoning tags emitted by some local/open-weights models."""
    return re.sub(r"<think>[\s\S]*?</think>", "", text, flags=re.IGNORECASE).strip()


def _extract_balanced_json(text: str) -> str | None:
    """Locate the first balanced JSON object ``{...}`` or array ``[...]`` span."""
    starts = [idx for idx in (text.find("{"), text.find("[")) if idx >= 0]
    if not starts:
        return None
    start = min(starts)
    opener = text[start]
    closer = "}" if opener == "{" else "]"
    depth = 0
    in_str = False
    escaped = False

    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


def parse_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a JSON object from raw provider output.

    Accepts plain JSON, fenced ```json blocks, or prose wrapping a single JSON object.
    Raises ``ProviderError`` if no valid JSON object can be decoded.
    """
    if not raw_text or not isinstance(raw_text, str):
        raise ProviderError("AI provider returned an empty response.")

    cleaned = _strip_think_tags(raw_text)
    candidates: list[str] = [cleaned]
    for match in _FENCE_RE.finditer(cleaned):
        candidates.append(match.group(1).strip())
    balanced = _extract_balanced_json(cleaned)
    if balanced:
        candidates.append(balanced)

    for candidate in candidates:
        if not candidate:
            continue
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data

    raise ProviderError("AI provider returned malformed or non-object JSON.")


def safe_parse_json(raw_text: str) -> dict[str, Any] | None:
    """Return a parsed JSON dict, or ``None`` when parsing fails."""
    try:
        return parse_json_object(raw_text)
    except ProviderError:
        return None

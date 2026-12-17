"""Shannon entropy helpers for secret detection and code anomaly feature extraction."""

from __future__ import annotations

import math
import re
from collections import Counter

_STRING_LITERAL_RE = re.compile(
    r"""(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'|`([^`\\]*(?:\\.[^`\\]*)*)`)"""
)


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def normalized_entropy(text: str) -> float:
    """Compute Shannon entropy normalized to [0.0, 1.0] against max possible bits."""
    if len(text) <= 1:
        return 0.0
    max_bits = math.log2(len(text))
    if max_bits <= 0.0:
        return 0.0
    return min(1.0, shannon_entropy(text) / max_bits)


def character_class_count(text: str) -> int:
    """Count distinct character classes present (lower, upper, digit, symbol)."""
    classes = 0
    if any("a" <= c <= "z" for c in text):
        classes += 1
    if any("A" <= c <= "Z" for c in text):
        classes += 1
    if any("0" <= c <= "9" for c in text):
        classes += 1
    if any(not c.isalnum() and not c.isspace() for c in text):
        classes += 1
    return classes


def is_high_entropy(
    text: str,
    *,
    min_length: int = 16,
    threshold: float = 3.5,
    min_classes: int = 2,
) -> bool:
    """Return True when ``text`` looks like a high-entropy token or secret."""
    if not text or len(text) < min_length:
        return False
    if any(ch.isspace() for ch in text):
        return False
    if character_class_count(text) < min_classes:
        return False
    return shannon_entropy(text) >= threshold


def extract_string_literals(source: str, *, min_length: int = 8) -> list[tuple[int, str]]:
    """Extract ``(line_number, literal_value)`` pairs from source code."""
    if not source:
        return []
    results: list[tuple[int, str]] = []
    for line_no, line in enumerate(source.splitlines(), start=1):
        for match in _STRING_LITERAL_RE.finditer(line):
            value = match.group(1) if match.group(1) is not None else (
                match.group(2) if match.group(2) is not None else match.group(3)
            )
            if value is not None and len(value) >= min_length:
                results.append((line_no, value))
    return results


def summarize_string_entropy(
    source: str,
    *,
    min_length: int = 8,
    high_threshold: float = 3.5,
) -> dict[str, float]:
    """Compute aggregate string-literal entropy statistics for a source file."""
    literals = extract_string_literals(source, min_length=min_length)
    if not literals:
        return {
            "literal_count": 0.0,
            "max_string_entropy": 0.0,
            "mean_string_entropy": 0.0,
            "high_entropy_literal_count": 0.0,
        }
    entropies = [shannon_entropy(val) for _, val in literals]
    high_count = sum(
        1 for _, val in literals if is_high_entropy(val, min_length=max(16, min_length), threshold=high_threshold)
    )
    return {
        "literal_count": float(len(literals)),
        "max_string_entropy": round(max(entropies), 6),
        "mean_string_entropy": round(sum(entropies) / len(entropies), 6),
        "high_entropy_literal_count": float(high_count),
    }

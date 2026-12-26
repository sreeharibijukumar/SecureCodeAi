"""Lightweight comment/string stripper and delimiter-balance checker for Java and JS.

Never executes source code. Used to reduce false positives on comments and to report
syntax/delimiter imbalance when analyzing Java and JavaScript files.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class LexResult:
    """Sanitized code view preserving exact line numbers plus syntax check metadata."""

    code_no_comments: str
    delimiter_balanced: bool
    unbalanced_detail: str | None = None
    string_literals: list[tuple[int, str]] = field(default_factory=list)


_MATCHING_OPEN = {")": "(", "]": "[", "}": "{"}
_OPENERS = {"(", "[", "{"}


def strip_c_style_comments(text: str, *, collect_strings: bool = False) -> LexResult:
    """Strip ``//`` and ``/* ... */`` comments while preserving every newline.

    Line numbers in ``code_no_comments`` remain identical to the original source.
    String literals are preserved intact so pattern rules can inspect SQL/HTML/URL
    expressions, while comment text is replaced with spaces so rules never fire on
    comments.
    """
    out: list[str] = []
    strings: list[tuple[int, str]] = []
    stack: list[tuple[str, int]] = []
    unbalanced_detail: str | None = None

    n = len(text)
    i = 0
    line = 1
    in_string: str | None = None
    str_buf: list[str] = []
    str_start_line = 1

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_string is not None:
            out.append(ch)
            if ch == "\\":
                if i + 1 < n:
                    out.append(nxt)
                    if collect_strings:
                        str_buf.append(ch)
                        str_buf.append(nxt)
                    if nxt == "\n":
                        line += 1
                    i += 2
                    continue
            elif ch == in_string:
                if collect_strings:
                    strings.append((str_start_line, "".join(str_buf)))
                    str_buf.clear()
                in_string = None
            else:
                if collect_strings:
                    str_buf.append(ch)
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Single-line comment
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                c = text[i]
                if c == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                if c == "\n":
                    out.append("\n")
                    line += 1
                else:
                    out.append(" ")
                i += 1
            continue

        # String literal start (supports template literals in JS)
        if ch in {'"', "'", "`"}:
            in_string = ch
            str_start_line = line
            out.append(ch)
            i += 1
            continue

        # Track delimiters outside comments and strings
        if ch in _OPENERS:
            stack.append((ch, line))
        elif ch in _MATCHING_OPEN:
            expected = _MATCHING_OPEN[ch]
            if not stack or stack[-1][0] != expected:
                if unbalanced_detail is None:
                    unbalanced_detail = f"Unexpected closing '{ch}' at line {line}"
            else:
                stack.pop()

        out.append(ch)
        if ch == "\n":
            line += 1
        i += 1

    if unbalanced_detail is None and stack:
        opener, open_line = stack[-1]
        unbalanced_detail = f"Unclosed '{opener}' opened at line {open_line}"
    if unbalanced_detail is None and in_string is not None:
        unbalanced_detail = f"Unterminated string literal started at line {str_start_line}"

    return LexResult(
        code_no_comments="".join(out),
        delimiter_balanced=(unbalanced_detail is None),
        unbalanced_detail=unbalanced_detail,
        string_literals=strings,
    )


def strip_python_comments(text: str) -> str:
    """Replace Python ``#`` comments with spaces while preserving line numbers."""
    import io
    import tokenize

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError):
        return text

    lines = text.splitlines(keepends=True)
    result = [list(ln) for ln in lines]
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            row_idx = tok.start[0] - 1
            if 0 <= row_idx < len(result):
                col_start = tok.start[1]
                col_end = tok.end[1]
                for c in range(col_start, min(col_end, len(result[row_idx]))):
                    if result[row_idx][c] != "\n":
                        result[row_idx][c] = " "
    return "".join("".join(chars) for chars in result)


def line_number_at(text: str, offset: int) -> int:
    """Return the 1-based line number for a character offset in ``text``."""
    return text.count("\n", 0, max(0, offset)) + 1

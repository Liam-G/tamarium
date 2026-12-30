"""Fail-closed lexical helpers shared by the runner and mutation gate."""

from __future__ import annotations

import re
from collections.abc import Iterable


def code_mask(source: str, *, strings: bool = False) -> str:
    """Keep offsets while masking nested comments and optionally quoted terms."""
    result = list(source)
    pos = 0
    depth = 0
    quote: str | None = None
    while pos < len(source):
        char = source[pos]
        following = source[pos : pos + 2]
        if depth:
            if following == "/*":
                depth += 1
                result[pos : pos + 2] = [" ", " "]
                pos += 2
                continue
            if following == "*/":
                depth -= 1
                result[pos : pos + 2] = [" ", " "]
                pos += 2
                continue
            if char != "\n":
                result[pos] = " "
        elif quote:
            if char == "\\" and pos + 1 < len(source):
                if strings:
                    result[pos : pos + 2] = [" ", " "]
                pos += 2
                continue
            if strings and char != "\n":
                result[pos] = " "
            if char == quote:
                quote = None
        elif following == "/*":
            depth = 1
            result[pos : pos + 2] = [" ", " "]
            pos += 2
            continue
        elif following == "//":
            finish = source.find("\n", pos)
            finish = len(source) if finish < 0 else finish
            result[pos:finish] = [" "] * (finish - pos)
            pos = finish
            continue
        elif char in ("'", '"'):
            quote = char
            if strings:
                result[pos] = " "
        pos += 1
    if depth or quote:
        raise ValueError("Unterminated comment or quoted text")
    return "".join(result)


def active_code(source: str, defines: Iterable[str]) -> str:
    """Mask comments, quoted terms and inactive preprocessor branches, keeping offsets.

    A condition other than a single name is not evaluated: both its branches stay.
    """
    names = set(defines)
    conditions: list[bool | None] = []
    lines: list[str] = []
    for line in code_mask(source, strings=True).split("\n"):
        active = False not in conditions
        directive = re.match(r"\s*#(ifdef|ifndef|else|endif|define)\b\s*(.*?)\s*$", line)
        if directive:
            word, argument = directive.groups()
            if word in ("ifdef", "ifndef"):
                simple = re.fullmatch(r"\w+", argument) is not None
                conditions.append((argument in names) == (word == "ifdef") if simple else None)
            elif word == "define":
                names.update([argument] if active else [])
            elif conditions:
                condition = conditions.pop()
                if word == "else":
                    conditions.append(None if condition is None else not condition)
        lines.append(line if active and not directive else " " * len(line))
    return "\n".join(lines)

"""A very small YAML writer.

Rules are written as YAML, and PyYAML is not in the standard library, so this
module emits the subset of YAML a Wazuh 5 rule and decoder use: nested maps,
lists of scalars, and lists of single-key maps (the shape Wazuh's own examples
use for ``normalize: - map:``).

Strings are single-quoted when a plain scalar would be ambiguous or when they
contain YAML indicators, which keeps regular expressions readable: inside
single quotes YAML does not process backslash escapes, so ``'[Ii]llegal user'``
reaches the Indexer exactly as written.
"""

from __future__ import annotations

import re
from typing import Any, List

#: Characters that cannot start a plain scalar.
_INDICATORS = set("-?:,[]{}#&*!|>'\"%@`")

_PLAIN_SAFE = re.compile(r"^[A-Za-z0-9_./][A-Za-z0-9_./ |()+*<>=-]*$")
_RESERVED = {
    "true",
    "false",
    "yes",
    "no",
    "on",
    "off",
    "null",
    "none",
    "~",
}


def _needs_quotes(text: str) -> bool:
    if text == "" or text != text.strip():
        return True
    if text.lower() in _RESERVED:
        return True
    if text[0] in _INDICATORS:
        return True
    if ": " in text or " #" in text or text.endswith(":"):
        return True
    if any(ch in text for ch in "\n\r\t"):
        return True
    # Anything that looks like a number is quoted so it stays a string.
    if re.fullmatch(r"[-+]?[0-9][0-9._eE+-]*", text):
        return True
    return not bool(_PLAIN_SAFE.match(text))


def _scalar(value: Any) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    if _needs_quotes(text):
        return "'" + text.replace("'", "''") + "'"
    return text


def _emit(value: Any, indent: int, out: List[str]) -> None:
    pad = " " * indent
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = _scalar(key)
            if isinstance(item, (dict, list)) and item:
                out.append("%s%s:" % (pad, key_text))
                _emit(item, indent + 2, out)
            elif isinstance(item, (dict, list)):
                out.append("%s%s: {}" % (pad, key_text) if isinstance(item, dict) else "%s%s: []" % (pad, key_text))
            else:
                out.append("%s%s: %s" % (pad, key_text, _scalar(item)))
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and item:
                keys = list(item.items())
                first_key, first_value = keys[0]
                if isinstance(first_value, (dict, list)) and first_value:
                    out.append("%s- %s:" % (pad, _scalar(first_key)))
                    _emit(first_value, indent + 4, out)
                else:
                    out.append("%s- %s: %s" % (pad, _scalar(first_key), _scalar(first_value)))
                for key, sub in keys[1:]:
                    if isinstance(sub, (dict, list)) and sub:
                        out.append("%s  %s:" % (pad, _scalar(key)))
                        _emit(sub, indent + 4, out)
                    else:
                        out.append("%s  %s: %s" % (pad, _scalar(key), _scalar(sub)))
            elif isinstance(item, (dict, list)):
                out.append("%s- []" % pad)
            else:
                out.append("%s- %s" % (pad, _scalar(item)))


def dump(document: dict) -> str:
    """Render one mapping as a YAML document (without the ``---`` marker)."""

    lines: List[str] = []
    _emit(document, 0, lines)
    return "\n".join(lines) + "\n"


def dump_stream(documents: List[dict]) -> str:
    """Render several mappings as one multi-document YAML file."""

    chunks = []
    for document in documents:
        chunks.append("---\n" + dump(document))
    return "".join(chunks)

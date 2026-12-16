"""Neutralize control characters in report text.

Everything a report says about a scanned file (job and step names, evidence,
file names) comes from that file, which an attacker controls in a pull
request. Terminal escape sequences (ESC, BEL, CSI…) could recolor, clear or
spoof the console and CI logs, and Unicode bidirectional overrides ("Trojan
Source") could make displayed text differ from what it is. Each such
character is replaced by a visible escape (``\\x1b``, ``\\u202e``) so the
evidence stays truthful and inert in every output format.
"""

from __future__ import annotations

import dataclasses
import functools
import re
from typing import Any

# C0 controls except tab/newline/carriage return, DEL, C1 controls, and the
# bidirectional / invisible formatting characters used in spoofing attacks.
_UNSAFE_RE = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)


def _escape(match: re.Match[str]) -> str:
    code = ord(match.group(0))
    return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"


@functools.lru_cache(maxsize=4096)
def clean(text: str) -> str:
    return _UNSAFE_RE.sub(_escape, text) if _UNSAFE_RE.search(text) else text


def clean_value(value: Any) -> Any:
    """Recursively clean strings inside lists, tuples and dicts."""
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, list):
        return [clean_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(clean_value(v) for v in value)
    if isinstance(value, dict):
        return {clean_value(k): clean_value(v) for k, v in value.items()}
    return value


def clean_dataclass(obj: Any) -> None:
    """Clean every string field of a (non-frozen) dataclass in place, recursing
    into nested dataclasses such as attack-path hops."""
    for f in dataclasses.fields(obj):
        value = getattr(obj, f.name)
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            clean_dataclass(value)
        elif isinstance(value, list) and value and dataclasses.is_dataclass(value[0]):
            for item in value:
                clean_dataclass(item)
        else:
            setattr(obj, f.name, clean_value(value))

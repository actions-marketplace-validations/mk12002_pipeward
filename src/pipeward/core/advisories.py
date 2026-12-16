"""Known-vulnerable GitHub Actions: load the packaged advisory snapshot and
decide whether a pinned ``uses:`` reference is affected.

The snapshot (``pipeward/data/action_advisories.json``) ships with the release
so scans stay fully offline. ``pipeward update`` refreshes it from the GitHub
Advisory Database. Version comparison is a small, dependency-free semver
subset: an action tag such as ``v46.0.0`` maps to the semver ``46.0.0``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path

_NUM_RE = re.compile(r"^\d+$")
# A moving tag resolves to whatever the owner points it at (v1, v46, main,
# master, latest). If an incident re-pointed tags, a moving tag is unsafe.
_MOVING_TAG_RE = re.compile(r"^v?\d+$|^(?:main|master|latest|head|trunk)$", re.IGNORECASE)


@dataclass(frozen=True)
class Advisory:
    action: str
    id: str
    cve: str
    severity: str
    introduced: str
    fixed: str
    tags_poisoned: bool
    summary: str
    url: str


@dataclass(frozen=True)
class AdvisoryHit:
    advisory: Advisory
    reason: str  # "version-in-range" | "moving-tag-poisoned"


def _parse_version(text: str) -> tuple[int, ...] | None:
    """``v46.0.1`` / ``46.0`` -> (46, 0, 1). None if not a numeric version."""
    core = text.strip()
    if core[:1] in ("v", "V"):
        core = core[1:]
    core = core.split("+", 1)[0].split("-", 1)[0]  # drop build / pre-release
    parts = core.split(".")
    if not parts or not all(_NUM_RE.match(p) for p in parts):
        return None
    return tuple(int(p) for p in parts)


def _pad(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def _in_range(version: str, introduced: str, fixed: str) -> bool:
    """[introduced, fixed): introduced default 0 means 'from the beginning'."""
    v = _parse_version(version)
    if v is None:
        return False
    if introduced and introduced != "0":
        lo = _parse_version(introduced)
        if lo is not None:
            vv, ll = _pad(v, lo)
            if vv < ll:
                return False
    if fixed:
        hi = _parse_version(fixed)
        if hi is not None:
            vv, hh = _pad(v, hi)
            if vv >= hh:
                return False
    return True


def _advisories_from(data: dict) -> tuple[Advisory, ...]:
    out = []
    for a in data.get("advisories", []):
        try:
            out.append(
                Advisory(
                    action=str(a["action"]).lower(),
                    id=str(a.get("id", "")),
                    cve=str(a.get("cve", "")),
                    severity=str(a.get("severity", "")),
                    introduced=str(a.get("introduced", "0")),
                    fixed=str(a.get("fixed", "")),
                    tags_poisoned=bool(a.get("tags_poisoned", False)),
                    summary=str(a.get("summary", "")),
                    url=str(a.get("url", "")),
                )
            )
        except (KeyError, TypeError):
            continue  # a malformed entry must not break the scan
    return tuple(out)


@lru_cache(maxsize=4)
def load_advisories(path: str | None = None) -> tuple[Advisory, ...]:
    """Load the snapshot. ``path`` overrides the packaged file (used by tests
    and after ``pipeward update`` writes a user copy)."""
    try:
        if path is not None:
            raw = Path(path).read_text(encoding="utf-8")
        else:
            raw = (
                resources.files("pipeward.data")
                .joinpath("action_advisories.json")
                .read_text(encoding="utf-8")
            )
        return _advisories_from(json.loads(raw))
    except (FileNotFoundError, ValueError, ModuleNotFoundError):
        return ()


def match(name: str, version: str | None, advisories: tuple[Advisory, ...]) -> AdvisoryHit | None:
    """Is this ``owner/action`` at this pinned ``version`` (tag text after ``@``,
    which may be a SHA, a semver tag or a moving tag) known vulnerable?"""
    key = name.lower()
    for adv in advisories:
        if adv.action != key:
            continue
        if version is None:
            continue
        if _in_range(version, adv.introduced, adv.fixed):
            return AdvisoryHit(adv, "version-in-range")
        # A SHA pin to a specific commit is trusted even for a poisoned action:
        # the user picked that exact commit. A moving tag is not.
        if adv.tags_poisoned and _MOVING_TAG_RE.match(version.strip()):
            return AdvisoryHit(adv, "moving-tag-poisoned")
    return None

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
    last_affected: str = ""  # inclusive upper bound when no fixed version exists
    exploited: str = ""  # day CISA listed the CVE as exploited in the wild
    epss: float = 0.0  # FIRST's estimate that it is exploited in the next 30 days, 0 to 1

    @property
    def exploitation(self) -> str:
        """What is known about real attacks, as a sentence for the finding, or ""."""
        parts = []
        if self.exploited:
            parts.append(f"CISA lists it as exploited in the wild since {self.exploited}")
        if self.epss >= 0.01:
            parts.append(f"EPSS gives it a {self.epss:.0%} chance of being exploited in 30 days")
        return "; ".join(parts) + "." if parts else ""


@dataclass(frozen=True)
class AdvisoryHit:
    advisory: Advisory
    # "version-in-range" | "moving-tag-poisoned" | "commit-comment-in-range"
    reason: str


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


def _in_range(version: str, introduced: str, fixed: str, last_affected: str = "") -> bool:
    """Is every release this tag can mean inside ``[introduced, fixed)``?

    A full version (``v4.1.2``) is one release. A shorter tag (``v4``, ``v4.1``)
    is usually moved to the newest release of that line, so it counts as affected
    only when the whole line is: ``v5`` with a fix in ``6``, but not ``v4`` with
    a fix in ``4.1.3``. Without a fix, ``last_affected`` is the inclusive end.
    """
    v = _parse_version(version)
    if v is None:
        return False
    if introduced and introduced != "0":
        lo = _parse_version(introduced)
        if lo is not None:
            # A line that starts before the affected range moved into it later.
            vv, ll = _pad(v, lo[: len(v)] if len(v) < 3 else lo)
            if vv < ll:
                return False
    hi = _parse_version(fixed) if fixed else None
    if hi is not None:
        if len(v) < 3 and len(v) < len(hi):
            end, hh = _pad((*v[:-1], v[-1] + 1), hi)
            return end <= hh
        vv, hh = _pad(v, hi)
        return vv < hh
    last = _parse_version(last_affected) if last_affected else None
    if last is not None:
        vv, ll = _pad(v, last)
        return vv <= ll
    return not fixed and not last_affected


def _exploitation(facts: object) -> tuple[str, float]:
    """(day CISA listed it, EPSS score); a malformed entry must not cost the advisory."""
    if not isinstance(facts, dict):
        return "", 0.0
    try:
        epss = min(max(float(facts.get("epss", 0)), 0.0), 1.0)
    except (TypeError, ValueError):
        epss = 0.0
    return str(facts.get("kev", "")), epss


def _advisories_from(data: dict) -> tuple[Advisory, ...]:
    out = []
    known = data.get("exploitation", {})
    known = known if isinstance(known, dict) else {}
    for a in data.get("advisories", []):
        try:
            kev, epss = _exploitation(known.get(str(a.get("cve", ""))))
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
                    last_affected=str(a.get("last_affected", "")),
                    exploited=kev,
                    epss=epss,
                )
            )
        except (KeyError, TypeError, AttributeError):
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


@dataclass(frozen=True)
class MaliciousCommit:
    """One incident whose attacker's commit is pinned here."""

    action: str
    cve: str
    date: str
    url: str


@lru_cache(maxsize=1)
def load_malicious_commits() -> dict[str, MaliciousCommit]:
    """Commit SHA to incident, from the packaged ``malicious_commits.json``."""
    try:
        raw = (
            resources.files("pipeward.data")
            .joinpath("malicious_commits.json")
            .read_text(encoding="utf-8")
        )
        return {
            sha: MaliciousCommit(i["action"], i["cve"], i["date"], i["url"])
            for i in json.loads(raw)["incidents"]
            for sha in i["commits"]
        }
    except (FileNotFoundError, ValueError, KeyError, ModuleNotFoundError):
        return {}


_RANK = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3}
_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_COMMENT_VERSION_RE = re.compile(r"(?<![\w.])v?\d+\.\d+\.\d+(?!\w|\.\d)")
# A short version needs its "v" ("# v45"), or to be the whole comment ("# 45.0"),
# so that a year or an issue number in a remark is not taken for a version.
_COMMENT_SHORT_RE = re.compile(
    r"(?<![\w.])v\d+(?:\.\d+)?(?!\w|\.\d)|^\d+(?:\.\d+)?$", re.IGNORECASE
)


def _comment_version(comment: str) -> str:
    """The version a pin's trailing comment names, full if it has one, or ""."""
    text = comment.strip()
    found = _COMMENT_VERSION_RE.search(text) or _COMMENT_SHORT_RE.search(text)
    return found.group(0) if found else ""


def match_all(
    name: str, version: str | None, advisories: tuple[Advisory, ...], comment: str = ""
) -> list[AdvisoryHit]:
    """Every advisory that covers ``name`` at ``version``, the worst first:
    known to be exploited, then by severity.

    ``version`` is the text after ``@``: a SHA, a version tag or a moving tag.
    ``name`` may point inside the action's repository (``owner/repo/init``).
    A commit SHA says nothing about its version, so for one the version in the
    trailing ``comment`` is used, which is how Dependabot and Renovate write it.
    A short one (``# v45``) is judged like the short tag. Where an incident only
    moved tags and no release is bad, the comment says nothing about the commit;
    :func:`load_malicious_commits` covers those.
    """
    if version is None:
        return []
    key = name.lower()
    ref = version.strip()
    is_commit = bool(_SHA_RE.match(ref))  # one made of digits only is still no version
    pinned = _comment_version(comment) if is_commit else ""
    hits: list[AdvisoryHit] = []
    for adv in advisories:
        if key != adv.action and not key.startswith(adv.action + "/"):
            continue
        bounds = (adv.introduced, adv.fixed, adv.last_affected)
        if not is_commit and _in_range(ref, *bounds):
            hits.append(AdvisoryHit(adv, "version-in-range"))
        elif pinned and (adv.fixed or not adv.tags_poisoned) and _in_range(pinned, *bounds):
            hits.append(AdvisoryHit(adv, "commit-comment-in-range"))
        # A commit the user chose is trusted even for a poisoned action.
        # A moving tag is not.
        elif adv.tags_poisoned and _MOVING_TAG_RE.match(ref):
            hits.append(AdvisoryHit(adv, "moving-tag-poisoned"))
    return sorted(
        hits,
        key=lambda h: (not h.advisory.exploited, _RANK.get(h.advisory.severity.lower(), 1)),
    )


def match(name: str, version: str | None, advisories: tuple[Advisory, ...]) -> AdvisoryHit | None:
    """The most severe advisory that covers this ``owner/action@version``, if any."""
    hits = match_all(name, version, advisories)
    return hits[0] if hits else None


def newest_fix(hits: list[AdvisoryHit]) -> str:
    """The lowest version that fixes every hit, or "" if one has no fix."""
    fixes = [h.advisory.fixed for h in hits]
    if not all(fixes):
        return ""
    return max(fixes, key=lambda f: _pad(_parse_version(f) or (0,), (0, 0, 0, 0))[0])

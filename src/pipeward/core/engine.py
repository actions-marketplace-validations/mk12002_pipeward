"""Scan orchestration: discover pipeline files → parse → rules → risk → Report.

Fully offline and static: files are read and parsed, never executed, and no
network access is performed. A file that fails to parse becomes a warning
plus a LOW R0 finding — one malformed workflow never aborts a scan.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from pipeward import TOOL_NAME, __version__
from pipeward.core import attack_paths, risk, taint
from pipeward.core.models import (
    Confidence,
    Finding,
    Pipeline,
    Report,
    ScanConfig,
    Severity,
    Trigger,
)
from pipeward.logging_config import get_logger
from pipeward.platforms import ALL_PLATFORMS
from pipeward.platforms.base import ParseError
from pipeward.platforms.github_actions import job_events, resolve_reachability
from pipeward.rules import ALL_RULE_MODULES

logger = get_logger(__name__)

# Hardening: pipeline files come from untrusted repositories. Real ones are
# tiny (the largest we've seen is well under 1 MB), so a generous size cap
# bounds parse time, regex work, and memory against a hostile giant file
# without affecting any legitimate input.
MAX_FILE_BYTES = 2_000_000

# Inline suppression: `# pipeward: ignore` (all rules),
# `# pipeward: ignore[R2,R5]` (rule ids) or `# pipeward: ignore[pwn-request]`
# (check kinds), as a trailing comment on the finding's line or on the line
# directly above it. `//` works for Jenkinsfiles.
SUPPRESS_RE = re.compile(
    r"(?:#|//)\s*pipeward:\s*ignore(?:\[([A-Za-z0-9,\s_-]+)\])?", re.IGNORECASE
)


def _parse_suppressions(text: str) -> dict[int, set[str] | None]:
    """Map of line number → suppressed rule ids (None = all rules).

    A marker on line N applies to findings on line N and line N+1, covering
    both trailing-comment and comment-above placement.
    """
    out: dict[int, set[str] | None] = {}
    for i, line in enumerate(text.splitlines(), start=1):
        m = SUPPRESS_RE.search(line)
        if not m:
            continue
        rules = (
            {r.strip().lower() for r in m.group(1).split(",") if r.strip()} if m.group(1) else None
        )
        for target in (i, i + 1):
            if rules is None or (target in out and out[target] is None):
                out[target] = None  # suppress-all wins
            else:
                out[target] = (out.get(target) or set()) | rules
    return out


def _is_suppressed(finding: Finding, suppressions: dict[int, set[str] | None]) -> bool:
    rules = suppressions.get(finding.line, "absent")
    if rules == "absent":
        return False
    return rules is None or finding.rule_id.lower() in rules or finding.kind.lower() in rules


def _load_gitignore(root: Path) -> list[str]:
    path = root / ".gitignore"
    if not path.is_file():
        return []
    patterns = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and not line.startswith("!"):
                patterns.append(line.rstrip("/"))
    except OSError:
        pass
    return patterns


def _ignored(rel_path: str, patterns: list[str]) -> bool:
    """Best-effort .gitignore matching (fnmatch on path segments; no negation)."""
    parts = rel_path.split("/")
    for pat in patterns:
        if "/" in pat:
            if fnmatch.fnmatch(rel_path, pat.lstrip("/")) or fnmatch.fnmatch(
                rel_path, pat.lstrip("/") + "/*"
            ):
                return True
        else:
            if any(fnmatch.fnmatch(part, pat) for part in parts):
                return True
    return False


def discover_files(root: Path) -> list[str]:
    """Repo-relative POSIX paths of all files under root, .git and .gitignore excluded."""
    patterns = _load_gitignore(root)
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for name in sorted(filenames):
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if not _ignored(rel, patterns):
                found.append(rel)
    return sorted(found)


@dataclass
class _Parsed:
    rel_path: str
    platform: str
    pipeline: Pipeline
    text: str


def _excluded(rel_path: str, patterns: tuple[str, ...]) -> bool:
    for pat in patterns:
        pat = pat.strip()
        while pat.startswith("./"):
            pat = pat[2:]  # only the "./" prefix: ".github/**" must keep its dot
        if not pat:
            continue
        if pat.endswith("/") and (rel_path + "/").startswith(pat):
            return True
        if fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(rel_path, pat.rstrip("/") + "/*"):
            return True
        if pat.endswith("/**") and rel_path.startswith(pat[:-3].rstrip("/") + "/"):
            return True
    return False


def _matches_disabled(finding: Finding, disabled: frozenset[str]) -> bool:
    return finding.rule_id.lower() in disabled or finding.kind.lower() in disabled


def scan(root: Path, config: ScanConfig | None = None, now: str | None = None) -> Report:
    config = config or ScanConfig()
    root = root.resolve()
    generated_at = now or datetime.now(UTC).isoformat(timespec="seconds")
    disabled = frozenset(d.strip().lower() for d in config.disabled if d.strip())

    platforms = {
        name: platform for name, platform in ALL_PLATFORMS.items() if name in config.platforms
    }

    findings: list[Finding] = []
    files_scanned: list[str] = []
    skipped: list[dict[str, str]] = []
    suppressed: list[dict[str, object]] = []
    platforms_seen: set[str] = set()
    parsed: list[_Parsed] = []

    all_files = [f for f in discover_files(root) if not _excluded(f, config.exclude)]
    logger.info(
        "scanning %s (%d files, platforms=%s)", root, len(all_files), ",".join(sorted(platforms))
    )
    # Phase 1 — discover and parse. A file belongs to exactly one platform.
    for rel_path in all_files:
        for name, platform in platforms.items():
            if not platform.matches(rel_path):
                continue
            files_scanned.append(rel_path)
            platforms_seen.add(name)
            result = _read_and_parse(root, rel_path, name, platform)
            if isinstance(result, _Parsed):
                parsed.append(result)
            else:
                findings.append(result[0])
                skipped.append(result[1])
            break

    # Phase 2 — cross-file linking: local reusable workflows and composite
    # actions inherit their callers' untrusted triggers and tainted inputs.
    _link(parsed)

    # Phase 3 — rules, inline suppressions, disabled checks.
    for item in parsed:
        suppressions = _parse_suppressions(item.text)
        for module in ALL_RULE_MODULES:
            for finding in module.check(item.pipeline, config):
                if disabled and _matches_disabled(finding, disabled):
                    continue
                if suppressions and _is_suppressed(finding, suppressions):
                    suppressed.append(
                        {
                            "file": finding.file_path,
                            "line": finding.line,
                            "rule_id": finding.rule_id,
                            "kind": finding.kind,
                        }
                    )
                else:
                    findings.append(finding)
        for warning in item.pipeline.warnings:
            skipped.append({"file": item.rel_path, "reason": f"note: {warning}"})
        for note in item.pipeline.linked_from:
            skipped.append({"file": item.rel_path, "reason": f"linked: {note}"})
    if disabled:
        findings = [f for f in findings if not _matches_disabled(f, disabled)]

    # Phase 4 — risk, baseline, attack paths, score.
    risk.assess(findings)
    baselined = [f for f in findings if f.fingerprint in config.baseline]
    if baselined:
        accepted = {id(f) for f in baselined}
        findings = [f for f in findings if id(f) not in accepted]
    paths = attack_paths.build([p.pipeline for p in parsed], findings)
    file_scores = risk.file_scores(findings, files_scanned)
    total = risk.repo_score(file_scores)
    return Report(
        tool=TOOL_NAME,
        version=__version__,
        target=root.as_posix(),
        generated_at=generated_at,
        platforms=sorted(platforms_seen),
        files_scanned=files_scanned,
        skipped=skipped,
        findings=findings,
        score=total,
        score_formula=risk.SCORE_FORMULA,
        priority_counts=risk.priority_counts(findings),
        suppressed=sorted(
            suppressed, key=lambda s: (s["file"], s["line"], s["rule_id"], s["kind"])
        ),
        grade=risk.grade(total),
        file_scores=file_scores,
        attack_paths=paths,
        baselined=baselined,
    )


def _read_and_parse(
    root: Path, rel_path: str, name: str, platform
) -> _Parsed | tuple[Finding, dict[str, str]]:
    full = root / rel_path
    # Never follow a symlinked pipeline file: on an untrusted repo it could
    # point at an arbitrary host file (e.g. /etc/passwd), whose contents would
    # then be read and could surface in the report. Legitimate pipeline files
    # are never symlinks.
    if full.is_symlink():
        logger.warning("skipping symlinked pipeline file: %s", rel_path)
        return (
            _parse_finding(rel_path, "skipped: symlinked file not followed"),
            {"file": rel_path, "reason": "symlink not followed"},
        )
    try:
        size = full.stat().st_size
    except OSError as exc:
        return _parse_finding(rel_path, f"unreadable file: {exc}"), {
            "file": rel_path,
            "reason": str(exc),
        }
    if size > MAX_FILE_BYTES:
        return (
            _parse_finding(
                rel_path,
                f"skipped: file is {size} bytes, over the {MAX_FILE_BYTES}-byte scan limit",
            ),
            {"file": rel_path, "reason": f"over size limit ({size} bytes)"},
        )
    try:
        text = full.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return _parse_finding(rel_path, f"unreadable file: {exc}"), {
            "file": rel_path,
            "reason": str(exc),
        }
    logger.debug("parsing %s as %s", rel_path, name)
    try:
        pipeline = platform.parse(text, rel_path)
    except ParseError as exc:
        logger.warning("parse error in %s: %s", rel_path, exc)
        return _parse_finding(rel_path, str(exc)), {"file": rel_path, "reason": str(exc)}
    except Exception as exc:  # defensive: no single file crashes a scan
        logger.error("unexpected parse failure in %s: %s", rel_path, exc)
        return _parse_finding(rel_path, f"unexpected parse failure: {exc}"), {
            "file": rel_path,
            "reason": f"unexpected: {exc}",
        }
    return _Parsed(rel_path, name, pipeline, text)


def _resolve_local(target: str, caller: str, by_path: dict[str, Pipeline]) -> Pipeline | None:
    """Resolve a local `uses: ./…` reference to a parsed pipeline.

    Workflow and action paths are relative to the repository root; when the
    scan root is above the repository (a monorepo or a directory of repos),
    the caller's repository root is the prefix before `.github/`.
    """
    rel = target[2:] if target.startswith("./") else target
    rel = rel.rstrip("/")
    prefix = ""
    for marker in (".github/", ".forgejo/", ".gitea/"):
        if marker in caller:
            prefix = caller[: caller.index(marker)]
            break
    for candidate in (rel, f"{rel}/action.yml", f"{rel}/action.yaml"):
        hit = by_path.get(prefix + candidate)
        if hit is not None:
            return hit
    return None


def _link(parsed: list[_Parsed]) -> None:
    github = [p.pipeline for p in parsed if p.pipeline.platform == "github"]
    by_path = {p.file_path: p for p in github}
    for _round in range(6):  # fixed point; call chains are short in practice
        changed = False
        for caller in github:
            _hits, calls = taint.github_propagation(caller)
            for call in calls:
                callee = _resolve_local(call.target, caller.file_path, by_path)
                if callee is not None and call.input_name not in callee.tainted_inputs:
                    callee.tainted_inputs[call.input_name] = call.chain[0]
                    changed = True
            for job in caller.jobs:
                untrusted = [
                    t
                    for t in caller.triggers
                    if t.untrusted_input and t.event in job_events(caller, job)
                ]
                if not untrusted:
                    continue
                for step in job.steps:
                    if not (step.uses and step.uses.is_local):
                        continue
                    callee = _resolve_local(step.uses.name, caller.file_path, by_path)
                    if callee is None or callee is caller:
                        continue
                    have = {t.event for t in callee.triggers}
                    added = False
                    for t in untrusted:
                        if t.event in have:
                            continue
                        callee.triggers.append(
                            Trigger(
                                event=t.event,
                                line=1,
                                qualifiers={"inherited_from": caller.file_path},
                                untrusted_privileged=t.untrusted_privileged and not job.guard,
                                untrusted_input=True,
                            )
                        )
                        added = True
                    if added:
                        note = (
                            f"called from {caller.file_path} (job '{job.name}', "
                            f"{', '.join(sorted(t.event for t in untrusted))})"
                        )
                        callee.linked_from.append(note)
                        resolve_reachability(callee)
                        changed = True
        if not changed:
            break


def _parse_finding(rel_path: str, reason: str) -> Finding:
    return Finding(
        rule_id="R0",
        kind="parse-error",
        message=(
            f"Pipeline file could not be parsed ({reason}). A malformed "
            "workflow may silently not run and is invisible to analysis."
        ),
        remediation="Fix the file so it parses; validate it with the platform's linter.",
        file_path=rel_path,
        line=1,
        key_path="",
        base_severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence=reason[:200],
    )

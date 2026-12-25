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
from pipeward.core import attack_paths, lockfile, risk, taint
from pipeward.core.models import (
    Confidence,
    Finding,
    Pipeline,
    Report,
    ScanConfig,
    Severity,
    Trigger,
)
from pipeward.core.sanitize import clean, clean_dataclass, clean_value
from pipeward.logging_config import get_logger
from pipeward.platforms import ALL_PLATFORMS
from pipeward.platforms.base import ParseError, collect_yaml_notes
from pipeward.platforms.github_actions import job_events, resolve_reachability
from pipeward.platforms.gitlab_ci import GitLabCIPlatform
from pipeward.rules import ALL_RULE_MODULES

logger = get_logger(__name__)

# Hardening: pipeline files come from untrusted repositories. Real ones are
# tiny (the largest we've seen is well under 1 MB), so a generous size cap
# bounds parse time, regex work, and memory against a hostile giant file
# without affecting any legitimate input.
MAX_FILE_BYTES = 2_000_000
MAX_EVIDENCE = 300  # characters of evidence kept per finding

# `skipped` also carries remarks about files that were analyzed.
NOTE_PREFIXES = ("note:", "linked:")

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


@dataclass(frozen=True)
class _IgnoreRule:
    pattern: str
    negated: bool
    dir_only: bool
    anchored: bool  # contains a slash: matched against the whole path


def _load_gitignore(root: Path) -> list[_IgnoreRule]:
    path = root / ".gitignore"
    if not path.is_file() or path.is_symlink():
        return []
    rules = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        line = line.rstrip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        if line.startswith("\\"):
            line = line[1:]  # escaped leading '#' or '!'
        dir_only = line.endswith("/")
        line = line.strip("/") if dir_only else line
        anchored = "/" in line
        line = line.lstrip("/")
        if line:
            rules.append(_IgnoreRule(line, negated, dir_only, anchored))
    return rules


def _rule_matches(rule: _IgnoreRule, rel_path: str, is_dir: bool) -> bool:
    if rule.dir_only and not is_dir:
        return False
    if rule.anchored:
        pat = rule.pattern
        return fnmatch.fnmatchcase(rel_path, pat) or (
            pat.startswith("**/") and fnmatch.fnmatchcase(rel_path, pat[3:])
        )
    return fnmatch.fnmatchcase(rel_path.rsplit("/", 1)[-1], rule.pattern)


def _ignored_entry(rel_path: str, rules: list[_IgnoreRule], is_dir: bool) -> bool:
    """git semantics for one path: the last matching rule wins."""
    verdict = False
    for rule in rules:
        if _rule_matches(rule, rel_path, is_dir):
            verdict = not rule.negated
    return verdict


def _dir_ignored(rel_dir: str, rules: list[_IgnoreRule]) -> bool:
    parts = rel_dir.split("/")
    return any(
        _ignored_entry("/".join(parts[:i]), rules, is_dir=True) for i in range(1, len(parts) + 1)
    )


def _ignored(rel_path: str, rules: list[_IgnoreRule]) -> bool:
    """Is a file ignored by .gitignore? As in git, a file inside an excluded
    directory cannot be re-included by a later negation."""
    if not rules:
        return False
    parent = rel_path.rpartition("/")[0]
    if parent and _dir_ignored(parent, rules):
        return True
    return _ignored_entry(rel_path, rules, is_dir=False)


# Files a CI platform runs from its canonical location. A .gitignore entry
# cannot stop GitHub/GitLab/… from running a committed file, so these are
# always scanned; otherwise a pull request could hide a workflow from Pipeward
# by adding one line to .gitignore.
_CANONICAL_RE = re.compile(
    r"^(\.github/workflows/[^/]+|\.forgejo/workflows/[^/]+|\.gitea/workflows/[^/]+"
    r"|\.github/actions/.+/action\.ya?ml|action\.ya?ml|\.gitlab-ci\.ya?ml|Jenkinsfile[^/]*"
    r"|azure-pipelines[^/]*\.ya?ml|\.azure-pipelines/[^/]+)$"
)
_CANONICAL_DIRS = (".github", ".forgejo", ".gitea", ".azure-pipelines")


def discover_files(root: Path) -> list[str]:
    """Repo-relative POSIX paths of all files under root, .git excluded.

    .gitignore is honored (negation included), except for pipeline files in
    their canonical locations, which CI runs whether or not they are ignored.
    """
    rules = _load_gitignore(root)
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        prefix = "" if rel_dir == "." else rel_dir + "/"
        keep = []
        for d in sorted(dirnames):
            if d == ".git":
                continue
            rel = prefix + d
            # Prune ignored directories, but never the canonical CI ones.
            if rules and rel.split("/")[0] not in _CANONICAL_DIRS and _dir_ignored(rel, rules):
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            rel = prefix + name
            if _CANONICAL_RE.match(rel) or not _ignored(rel, rules):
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
            if not platform.matches(rel_path) and not (
                platform.candidate(rel_path) and _sniff(root / rel_path, platform)
            ):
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

    # Phase 1b — GitLab `include: local:` files are part of the pipeline: parse
    # them too, inheriting the including file's workflow rules.
    if "gitlab" in platforms:
        known = set(files_scanned)
        for rel_path, result in _gitlab_local_includes(root, parsed, all_files, known):
            files_scanned.append(rel_path)
            if isinstance(result, _Parsed):
                parsed.append(result)
            else:
                findings.append(result[0])
                skipped.append(result[1])

    # Phase 1c — actions pinned by GitHub's lockfile are not mutable references.
    skipped.extend(_apply_lockfiles(root, parsed))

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

    # Report text comes from untrusted files: neutralize control characters
    # before fingerprints are used (baselines) and before anything is emitted.
    # Evidence is capped and exact duplicates (e.g. one expression repeated
    # thousands of times on one line) collapse to one finding, so a hostile
    # file cannot make the scan quadratic.
    unique: dict[tuple, Finding] = {}
    for finding in findings:
        if len(finding.evidence) > MAX_EVIDENCE:
            finding.evidence = finding.evidence[: MAX_EVIDENCE - 1] + "…"
        clean_dataclass(finding)
        key = (
            finding.rule_id,
            finding.kind,
            finding.file_path,
            finding.line,
            finding.job_name,
            finding.step_name,
            finding.key_path,
            finding.message,
            finding.evidence,
        )
        unique.setdefault(key, finding)
    findings = list(unique.values())
    skipped = clean_value(skipped)
    suppressed = clean_value(suppressed)

    # Phase 4 — risk, baseline, attack paths, score.
    risk.assess(findings)
    baselined = [f for f in findings if f.fingerprint in config.baseline]
    if baselined:
        accepted = {id(f) for f in baselined}
        findings = [f for f in findings if id(f) not in accepted]
    paths = attack_paths.build([p.pipeline for p in parsed], findings)
    for path in paths:
        clean_dataclass(path)
    files_scanned = [clean(f) for f in files_scanned]
    unread = sorted({s["file"] for s in skipped if not s["reason"].startswith(NOTE_PREFIXES)})
    file_scores = risk.file_scores(findings, [f for f in files_scanned if f not in set(unread)])
    total = risk.repo_score(file_scores)
    coverage = "none" if total is None else "partial" if unread else "complete"
    if total is not None and unread:
        total = min(total, 99)
    return Report(
        tool=TOOL_NAME,
        version=__version__,
        target=clean(root.as_posix()),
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
        grade=risk.grade(total) if total is not None and not unread else "",
        file_scores=file_scores,
        attack_paths=paths,
        baselined=baselined,
        coverage=coverage,
        unread=unread,
    )


def _apply_lockfiles(root: Path, parsed: list[_Parsed]) -> list[dict[str, str]]:
    """Mark actions that the repository's ``actions.lock`` pins to a commit."""
    notes: list[dict[str, str]] = []
    loaded: dict[str, dict[str, frozenset[str]]] = {}
    for item in parsed:
        at = item.rel_path.rfind(".github/workflows/")
        if item.platform != "github" or at < 0:
            continue
        prefix, workflow = item.rel_path[:at], item.rel_path[at:]
        if prefix not in loaded:
            loaded[prefix] = {}
            path = root / (prefix + lockfile.LOCKFILE)
            try:
                if path.is_symlink():
                    raise lockfile.LockfileError("it is a symbolic link")
                if path.is_file():
                    if path.stat().st_size > MAX_FILE_BYTES:
                        raise lockfile.LockfileError("it is too large")
                    loaded[prefix] = lockfile.parse(path.read_bytes().decode("utf-8"))
            except (OSError, UnicodeDecodeError, lockfile.LockfileError) as exc:
                logger.warning("ignoring %s: %s", prefix + lockfile.LOCKFILE, exc)
                notes.append(
                    {
                        "file": prefix + lockfile.LOCKFILE,
                        "reason": f"note: lockfile not used, actions judged as unlocked: {exc}",
                    }
                )
        count = lockfile.apply(item.pipeline, loaded[prefix].get(workflow, frozenset()))
        if count:
            notes.append(
                {
                    "file": item.rel_path,
                    "reason": f"note: {count} action reference(s) pinned by actions.lock",
                }
            )
    return notes


MAX_GITLAB_INCLUDES = 150  # GitLab's own limit per pipeline


class _GitLabIncluded:
    """Parses a locally included GitLab file with the includer's workflow rules."""

    def __init__(self, workflow_mr: bool) -> None:
        self.workflow_mr = workflow_mr

    def parse(self, text: str, rel_path: str) -> Pipeline:
        return GitLabCIPlatform().parse(text, rel_path, inherited_workflow_mr=self.workflow_mr)


def _gitlab_local_targets(target: str, all_files: list[str]) -> list[str]:
    """Resolve a GitLab `include: local:` path (repo-root relative, `*`/`**` globs)."""
    path = target.strip().lstrip("/")
    if not path or "$" in path or ".." in path.split("/"):
        return []  # CI variables cannot be resolved statically; never leave the root
    if not path.lower().endswith((".yml", ".yaml")):
        return []
    if "*" not in path:
        return [path] if path in all_files else []
    return [f for f in all_files if fnmatch.fnmatchcase(f, path)]


def _gitlab_local_includes(
    root: Path, parsed: list[_Parsed], all_files: list[str], known: set[str]
) -> list[tuple[str, _Parsed | tuple[Finding, dict[str, str]]]]:
    out: list[tuple[str, _Parsed | tuple[Finding, dict[str, str]]]] = []
    queue = [p for p in parsed if p.platform == "gitlab"]
    while queue and len(out) < MAX_GITLAB_INCLUDES:
        parent = queue.pop(0)
        workflow_mr = bool(parent.pipeline.meta.get("workflow_mr"))
        for inc in parent.pipeline.includes:
            if inc.kind != "local":
                continue
            for rel_path in _gitlab_local_targets(inc.target, all_files):
                if rel_path in known or len(out) >= MAX_GITLAB_INCLUDES:
                    continue
                known.add(rel_path)
                result = _read_and_parse(root, rel_path, "gitlab", _GitLabIncluded(workflow_mr))
                if isinstance(result, _Parsed):
                    result.pipeline.linked_from.append(f"included by {parent.rel_path}")
                    queue.append(result)
                out.append((rel_path, result))
    return out


def _sniff(full: Path, platform) -> bool:
    """Content check for a candidate file (never follows symlinks or reads huge files)."""
    try:
        if full.is_symlink() or full.stat().st_size > MAX_FILE_BYTES:
            return False
        return bool(platform.sniff(full.read_bytes().decode("utf-8")))
    except (OSError, UnicodeDecodeError):
        return False


def _read_and_parse(
    root: Path, rel_path: str, name: str, platform
) -> _Parsed | tuple[Finding, dict[str, str]]:
    full = root / rel_path
    # Never follow a symlinked pipeline file: on an untrusted repo it could
    # point at an arbitrary host file (e.g. /etc/passwd), whose contents would
    # then be read and could surface in the report. Legitimate pipeline files
    # are never symlinks.
    if full.is_symlink():
        logger.info("skipping symlinked pipeline file: %s", rel_path)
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
        with collect_yaml_notes() as notes:
            pipeline = platform.parse(text, rel_path)
        pipeline.warnings.extend(notes)
    except ParseError as exc:
        reason = " ".join(str(exc).removeprefix(f"{rel_path}: ").split())
        logger.info("parse error in %s: %s", rel_path, reason)
        return _parse_finding(rel_path, reason), {"file": rel_path, "reason": reason}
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
    rel = target[2:] if target.startswith(("./", "$/")) else target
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


def _demote_trusted_workflow_run(github: list[Pipeline]) -> None:
    """A ``workflow_run`` job is only outsider-reachable if one of the upstream
    workflows it names can itself run on an attacker event. When every named
    upstream is in the repo and none of them has an untrusted trigger (they run
    only on push / tag / release / schedule / dispatch), the workflow_run input
    is maintainer-controlled: demote it so it is not treated as untrusted.

    Conservative: if an upstream is not found in the scanned set, or the trigger
    names no workflows (it then fires for every workflow), nothing is demoted.
    """
    by_name: dict[str, list[Pipeline]] = {}
    for p in github:
        if p.name:
            by_name.setdefault(p.name.strip(), []).append(p)

    def upstream_untrusted(names: list[str]) -> bool | None:
        result = False
        for raw in names:
            ups = by_name.get(raw.strip())
            if not ups:
                return None  # unknown upstream: stay conservative
            for up in ups:
                if any(t.untrusted_input for t in up.triggers):
                    result = True
        return result

    changed = False
    for p in github:
        for t in p.triggers:
            if t.event != "workflow_run" or not t.untrusted_input:
                continue
            raw = t.qualifiers.get("upstream_workflows")
            if not raw:
                continue
            verdict = upstream_untrusted(raw.split("\n"))
            if verdict is False:
                t.untrusted_privileged = False
                t.untrusted_input = False
                t.qualifiers = {**t.qualifiers, "upstream_trusted": "1"}
                changed = True
        if changed:
            resolve_reachability(p)


def _link(parsed: list[_Parsed]) -> None:
    github = [p.pipeline for p in parsed if p.pipeline.platform == "github"]
    by_path = {p.file_path: p for p in github}
    _demote_trusted_workflow_run(github)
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
                                qualifiers={
                                    "inherited_from": caller.file_path,
                                    **(
                                        {"approval_gate": job.approval_gate}
                                        if job.approval_gate
                                        else {}
                                    ),
                                },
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

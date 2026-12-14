"""Autofix: rewrite GitHub-family workflows to remove fixable findings.

Fixes are line-precise text edits — comments, quoting and layout outside the
edited lines are preserved byte-for-byte (a YAML round-trip dump would not).
Every edit is verified: the file is re-parsed and re-scanned, and a fix that
does not make its finding disappear, or that breaks parsing, is reverted.

Safe fixes (applied by default):
  * credential-persistence → add ``persist-credentials: false`` to checkout;
  * expression-injection → move ``${{ <untrusted> }}`` from the script into
    the step's ``env:`` and reference it as ``${NAME}`` (``$env:NAME`` for
    PowerShell).

Unsafe fixes (``--unsafe``; may change behaviour):
  * missing-permissions → add a top-level ``permissions: contents: read``
    (jobs that need more must then declare it).
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from pipeward.core import risk, taint
from pipeward.core.engine import MAX_FILE_BYTES, _excluded, discover_files
from pipeward.core.models import Finding, Pipeline, ScanConfig, Step
from pipeward.platforms.base import ParseError
from pipeward.platforms.github_actions import (
    ForgejoActionsPlatform,
    GiteaActionsPlatform,
    GitHubActionsPlatform,
)
from pipeward.rules import ALL_RULE_MODULES

SAFE_KINDS = ("credential-persistence", "expression-injection")
UNSAFE_KINDS = ("missing-permissions",)
_PLATFORMS = (GitHubActionsPlatform(), ForgejoActionsPlatform(), GiteaActionsPlatform())
_SIMPLE_EXPR_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


@dataclass
class FileFix:
    path: str
    original: str
    fixed: str
    applied: list[str] = field(default_factory=list)  # "kind@line"
    skipped: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.original != self.fixed

    def diff(self) -> str:
        return "".join(
            difflib.unified_diff(
                self.original.splitlines(keepends=True),
                self.fixed.splitlines(keepends=True),
                fromfile=f"a/{self.path}",
                tofile=f"b/{self.path}",
            )
        )


def _platform_for(rel_path: str):
    for platform in _PLATFORMS:
        if platform.matches(rel_path):
            return platform
    return None


def _scan_text(text: str, rel_path: str) -> tuple[Pipeline, list[Finding]] | None:
    platform = _platform_for(rel_path)
    if platform is None:
        return None
    try:
        pipeline = platform.parse(text, rel_path)
    except ParseError:
        return None
    findings: list[Finding] = []
    for module in ALL_RULE_MODULES:
        findings.extend(module.check(pipeline, ScanConfig()))
    risk.assess(findings)
    return pipeline, findings


# -- text helpers -----------------------------------------------------------------


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _step_block(lines: list[str], step: Step) -> tuple[int, int, int] | None:
    """(start index, end index exclusive, key indent) of a `- ` step item."""
    start = step.line - 1
    if not (0 <= start < len(lines)) or not lines[start].lstrip().startswith("-"):
        return None
    dash = _indent(lines[start])
    after_dash = lines[start][dash + 1 :]
    key_indent = dash + 1 + (len(after_dash) - len(after_dash.lstrip(" ")))
    end = start + 1
    while end < len(lines):
        ln = lines[end]
        if ln.strip() and not ln.lstrip().startswith("#") and _indent(ln) <= dash:
            break
        end += 1
    while end - 1 > start and not lines[end - 1].strip():
        end -= 1
    return start, end, key_indent


def _find_step(pipeline: Pipeline, finding: Finding) -> Step | None:
    for job in pipeline.jobs:
        for step in job.steps:
            if finding.key_path == step.key_path or finding.key_path.startswith(
                step.key_path + "."
            ):
                return step
    return None


def _env_name(expr: str) -> str:
    if expr == "github.head_ref":
        return "GITHUB_HEAD_REF"  # set by the runner already
    name = expr[len("github.event.") :] if expr.startswith("github.event.") else expr
    return re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper()


# -- fixers -----------------------------------------------------------------------


def _fix_credential_persistence(text: str, pipeline: Pipeline, finding: Finding) -> str | None:
    step = _find_step(pipeline, finding)
    lines = text.splitlines()
    block = _step_block(lines, step) if step else None
    if block is None:
        return None
    start, end, key = block
    for i in range(start, end):
        stripped = lines[i].strip()
        if (i == start and stripped.lstrip("- ").startswith("with:")) or (
            i > start and _indent(lines[i]) == key and stripped.startswith("with:")
        ):
            if stripped.rstrip().endswith("with:"):
                child = key + 2
                for j in range(i + 1, end):
                    if lines[j].strip():
                        child = _indent(lines[j])
                        break
                lines.insert(i + 1, " " * child + "persist-credentials: false")
                return "\n".join(lines) + "\n"
            return None  # flow-style with: {…} — leave to a human
    lines[end:end] = [" " * key + "with:", " " * (key + 2) + "persist-credentials: false"]
    return "\n".join(lines) + "\n"


def _fix_expression_injection(text: str, pipeline: Pipeline, finding: Finding) -> str | None:
    step = _find_step(pipeline, finding)
    if step is None or not step.run:
        return None
    shell = (step.shell or "bash").lower()
    if shell in ("bash", "sh"):
        ref = "${{{name}}}"
    elif shell in ("pwsh", "powershell"):
        ref = "$env:{name}"
    else:
        return None
    hits = taint.github_run_sinks(step)
    lines = text.splitlines()
    block = _step_block(lines, step)
    if not hits or block is None:
        return None
    start, end, key = block
    # The run scalar region: from the run: key to the next sibling key.
    run_start = step.run_line - 1 if step.run_line else start
    run_end = end
    for i in range(run_start + 1, end):
        if _indent(lines[i]) == key and re.match(r"\s*[\w-]+\s*:", lines[i]):
            run_end = i
            break
    new_env: dict[str, str] = {}
    for hit in hits:
        expr = hit.expression.strip()
        if not _SIMPLE_EXPR_RE.match(expr):
            return None
        name = _env_name(expr)
        existing = step.env.get(name)
        if existing is not None and str(existing).replace(" ", "") != f"${{{{{expr}}}}}":
            name = f"{name}_VALUE"
        pattern = re.compile(r"\$\{\{\s*" + re.escape(expr) + r"\s*\}\}")
        replacement = ref.format(name=name).replace("\\", "\\\\")
        for i in range(run_start, run_end):
            lines[i] = pattern.sub(replacement, lines[i])
        if name != "GITHUB_HEAD_REF" and name not in step.env:
            new_env[name] = expr
    if new_env:
        env_line = next(
            (
                i
                for i in range(start, end)
                if (_indent(lines[i]) == key or i == start)
                and lines[i].strip().lstrip("- ").rstrip() == "env:"
            ),
            None,
        )
        entries = [f"{n}: ${{{{ {e} }}}}" for n, e in sorted(new_env.items())]
        if env_line is not None:
            child = key + 2
            for j in range(env_line + 1, end):
                if lines[j].strip():
                    child = _indent(lines[j])
                    break
            lines[env_line + 1 : env_line + 1] = [" " * child + e for e in entries]
        else:
            # Insert before the run: key so the block scalar is not split.
            insert_at = run_start if run_start > start else end
            if insert_at == start:
                insert_at = end
            lines[insert_at:insert_at] = [" " * key + "env:"] + [
                " " * (key + 2) + e for e in entries
            ]
    return "\n".join(lines) + "\n"


def _fix_missing_permissions(text: str, pipeline: Pipeline, finding: Finding) -> str | None:
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if re.match(r"^jobs\s*:", ln):
            lines[i:i] = ["permissions:", "  contents: read", ""]
            return "\n".join(lines) + "\n"
    return None


FIXERS: dict[str, Callable[[str, Pipeline, Finding], str | None]] = {
    "credential-persistence": _fix_credential_persistence,
    "expression-injection": _fix_expression_injection,
    "missing-permissions": _fix_missing_permissions,
}


def fix_text(text: str, rel_path: str, unsafe: bool = False) -> FileFix:
    """Apply every verified fix to one file's text."""
    kinds = SAFE_KINDS + (UNSAFE_KINDS if unsafe else ())
    # Fixers work on LF text; the file's own line-ending style and final
    # newline are restored at the end so a fix never rewrites untouched lines.
    newline = "\r\n" if "\r\n" in text else "\n"
    result = FileFix(rel_path, text, text.replace("\r\n", "\n"))
    failed: set[str] = set()
    for _ in range(50):
        scanned = _scan_text(result.fixed, rel_path)
        if scanned is None:
            break
        pipeline, findings = scanned
        target = next(
            (f for f in findings if f.kind in kinds and f.fingerprint not in failed), None
        )
        if target is None:
            break
        candidate = FIXERS[target.kind](result.fixed, pipeline, target)
        verified = False
        if candidate is not None and candidate != result.fixed:
            rescanned = _scan_text(candidate, rel_path)
            if rescanned is not None:
                remaining = {(f.kind, f.key_path) for f in rescanned[1]}
                introduced = {f.kind for f in rescanned[1]} - {f.kind for f in findings}
                verified = (
                    (target.kind, target.key_path) not in remaining
                    and len(rescanned[0].jobs) == len(pipeline.jobs)
                    and not introduced
                )
        if verified and candidate is not None:
            result.fixed = candidate
            result.applied.append(f"{target.kind}@{target.line}")
        else:
            failed.add(target.fingerprint)
            result.skipped.append(f"{target.kind}@{target.line}")
    if not result.applied:
        result.fixed = text
        return result
    fixed = result.fixed
    if not text.endswith(("\n", "\r")):
        fixed = fixed.rstrip("\n")
    result.fixed = fixed.replace("\n", newline)
    return result


def fix_tree(root: Path, unsafe: bool = False, exclude: tuple[str, ...] = ()) -> list[FileFix]:
    root = root.resolve()
    out: list[FileFix] = []
    for rel_path in discover_files(root):
        if _excluded(rel_path, exclude) or _platform_for(rel_path) is None:
            continue
        full = root / rel_path
        try:
            if full.is_symlink() or full.stat().st_size > MAX_FILE_BYTES:
                continue
            text = full.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        fixed = fix_text(text, rel_path, unsafe=unsafe)
        if fixed.changed or fixed.skipped:
            out.append(fixed)
    return out

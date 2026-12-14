"""R7 — Unsound conditions: `if:` gates that do not gate.

Security gates in GitHub Actions are usually `if:` expressions — "only for
same-repo PRs", "only for maintainers", "only for Dependabot". Three
recurring mistakes silently turn them off:

* **always-true conditions** — a block scalar (``if: |``) keeps a trailing
  newline, and text outside a single ``${{ }}`` (``${{ a }} && ${{ b }}``)
  turns the expression into a non-empty string; both are always truthy;
* **spoofable bot checks** — ``github.actor == 'dependabot[bot]'`` names
  whoever caused the *latest* event, which an attacker can arrange to be the
  bot on a PR they control;
* **substring contains()** — ``contains('main release', github.head_ref)``
  is a substring test, so a branch named ``mai`` passes.

This is the "control-flow weakness" class that a 2026 comparative study of
nine Actions scanners found no tool actually detects in practice.
"""

from __future__ import annotations

import re

from portcullis.core import taint
from portcullis.core.models import (
    Confidence,
    Finding,
    Job,
    Pipeline,
    RuleMeta,
    ScanConfig,
    Severity,
    Step,
)
from portcullis.platforms.github_actions import is_unsound_condition

RULES = [
    RuleMeta(
        rule_id="R7",
        name="Unsound conditions",
        summary=(
            "if: gates that never gate: always-true conditions (block scalars, "
            "text outside a single ${{ }}), spoofable bot-actor checks, and "
            "substring contains() tests on attacker-influenced values."
        ),
        fp_note=(
            "An always-true condition on a cosmetic step is harmless; severity "
            "is raised only when the condition reads like a security gate "
            "(actor, association, fork, event or label checks)."
        ),
    )
]

SECURITY_GATE_RE = re.compile(
    r"actor|author_association|event_name|head\.repo|head_repository|fork|labels|"
    r"github\.repository|permission|sender",
    re.IGNORECASE,
)
BOT_ACTOR_RE = re.compile(r"github\.(actor|triggering_actor)\s*==\s*'([^']*\[bot\])'")
LITERAL_CONTAINS_RE = re.compile(r"contains\(\s*'([^']*)'\s*,\s*([^)]+)\)")
SPOOFABLE_EVENTS = {"pull_request_target", "workflow_run", "pull_request", "issue_comment"}


def check(pipeline: Pipeline, config: ScanConfig) -> list[Finding]:
    if pipeline.platform != "github":
        return []
    findings: list[Finding] = []
    events = pipeline.trigger_events()
    for job in pipeline.jobs:
        targets: list[tuple[str | None, int, str, Step | None]] = [
            (job.condition, job.condition_line or job.line, f"{job.key_path}.if", None)
        ]
        for step in job.steps:
            targets.append(
                (step.condition, step.condition_line or step.line, f"{step.key_path}.if", step)
            )
        for cond, line, key_path, target_step in targets:
            if not cond:
                continue
            findings.extend(
                _check_condition(pipeline, job, target_step, cond, line, key_path, events)
            )
    return findings


def _finding(
    pipeline: Pipeline,
    job: Job,
    step: Step | None,
    line: int,
    key_path: str,
    kind: str,
    message: str,
    remediation: str,
    severity: Severity,
    confidence: Confidence,
    evidence: str,
) -> Finding:
    return Finding(
        rule_id="R7",
        kind=kind,
        message=message,
        remediation=remediation,
        file_path=pipeline.file_path,
        line=line,
        key_path=key_path,
        job_name=job.name,
        step_name=step.name if step else None,
        base_severity=severity,
        confidence=confidence,
        evidence=evidence.strip()[:200],
        untrusted_reachable=job.reachable_from_untrusted,
    )


def _check_condition(
    pipeline: Pipeline,
    job: Job,
    step: Step | None,
    cond: str,
    line: int,
    key_path: str,
    events: set[str],
) -> list[Finding]:
    findings: list[Finding] = []
    where = f"step '{step.name}'" if step else f"job '{job.name}'"
    gate = bool(SECURITY_GATE_RE.search(cond))

    if is_unsound_condition(cond):
        findings.append(
            _finding(
                pipeline,
                job,
                step,
                line,
                key_path,
                "unsound-condition",
                (
                    f"The if: condition of {where} is always true: "
                    + (
                        "it is a block scalar whose trailing newline makes the value a "
                        "non-empty string"
                        if cond != cond.strip()
                        else "text outside a single ${{ }} wrapper turns the whole "
                        "value into a non-empty string"
                    )
                    + ", so the expression inside is never evaluated as a gate."
                    + (
                        " It reads like a security gate, which is therefore disabled."
                        if gate
                        else ""
                    )
                ),
                (
                    "Write the condition as a single expression on one line — "
                    "if: ${{ a && b }} or if: a && b — and avoid |/> block scalars for if:."
                ),
                Severity.HIGH if gate else Severity.MEDIUM,
                Confidence.HIGH,
                cond,
            )
        )

    bot = BOT_ACTOR_RE.search(cond)
    if bot and events & SPOOFABLE_EVENTS:
        findings.append(
            _finding(
                pipeline,
                job,
                step,
                line,
                key_path,
                "spoofable-bot-check",
                (
                    f"{where} trusts github.{bot.group(1)} == '{bot.group(2)}'. The actor "
                    "is whoever caused the latest event, not who authored the change — an "
                    "attacker can arrange for the bot to be the actor on a PR they "
                    "control and pass the check."
                ),
                (
                    "Check the immutable author instead, e.g. "
                    "github.event.pull_request.user.login == 'dependabot[bot]', and keep "
                    "the job free of secrets it does not need."
                ),
                Severity.MEDIUM,
                Confidence.MEDIUM,
                bot.group(0),
            )
        )

    for m in LITERAL_CONTAINS_RE.finditer(cond):
        needle = m.group(2).strip()
        if needle.startswith("'") or not re.search(r"[A-Za-z_]+\.", needle):
            continue
        attacker = taint.is_github_untrusted(needle)
        findings.append(
            _finding(
                pipeline,
                job,
                step,
                line,
                key_path,
                "unsound-contains",
                (
                    f"{where} tests contains('{m.group(1)}', {needle}). With a string as "
                    "the first argument, contains() is a substring test, so any value "
                    f"that is a substring of '{m.group(1)}' passes"
                    + (" — and this value is attacker-controlled." if attacker else ".")
                ),
                (
                    'Compare against an array: contains(fromJSON(\'["main","release"]\'), '
                    f"{needle}), or use explicit == comparisons."
                ),
                Severity.MEDIUM if attacker else Severity.LOW,
                Confidence.MEDIUM,
                m.group(0),
            )
        )
    return findings

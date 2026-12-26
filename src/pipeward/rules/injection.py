"""R2 — Expression injection: untrusted context interpolated into shell/script.

The deepest rule. Uses core.taint for lightweight source→sink reachability:
an attacker-controllable context value (PR title, issue body, branch name…)
interpolated *directly* into a run/script line becomes part of the command
the shell parses. The safe pattern — routing through env: and referencing a
quoted shell variable — is never flagged and is the recommended remediation.
"""

from __future__ import annotations

import re

from pipeward.core import taint
from pipeward.core.models import (
    Confidence,
    Finding,
    Pipeline,
    RuleMeta,
    ScanConfig,
    Severity,
    Step,
)
from pipeward.rules.common import capped_confidence

RULES = [
    RuleMeta(
        rule_id="R2",
        name="Expression injection",
        summary=(
            "Attacker-controllable context (PR/issue titles and bodies, "
            "comments, head refs, commit messages, MR variables, CHANGE_* "
            "values, Azure predefined variables) interpolated into a shell "
            "run/script line — directly, or indirectly through step outputs, "
            "$GITHUB_ENV, job outputs and reusable-workflow/composite inputs."
        ),
        fp_note=(
            "Interpolating trusted context (github.sha, github.repository) is "
            "safe and not flagged. The fix is routing the value through env: "
            "and referencing it as a quoted shell variable."
        ),
    )
]

GITHUB_REMEDIATION = (
    "Route the value through env: and reference it as a quoted shell variable, "
    'e.g. env: TITLE: ${{ <expr> }} then run: echo "$TITLE". The shell then '
    "receives the value as data, never as command text."
)


def check(pipeline: Pipeline, config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []
    for job in pipeline.jobs:
        for step in job.steps:
            if pipeline.platform == "github":
                findings.extend(_github_step(pipeline, job.name, step, job))
            elif pipeline.platform == "gitlab":
                findings.extend(_gitlab_step(pipeline, job.name, step, job))
            elif pipeline.platform == "jenkins":
                findings.extend(_jenkins_step(pipeline, job.name, step, job))
            elif pipeline.platform == "azure":
                findings.extend(_azure_step(pipeline, job.name, step, job))
    if pipeline.platform == "github":
        findings.extend(_github_indirect(pipeline))
    return findings


def _github_indirect(pipeline: Pipeline) -> list[Finding]:
    """Untrusted data reaching a sink through outputs, env, needs or inputs."""
    findings: list[Finding] = []
    hits, _calls = taint.github_propagation(pipeline)
    input_events = {t.event for t in pipeline.triggers if t.untrusted_input}
    for hit in hits:
        if taint.through_agent(hit.chain):
            continue  # R8 agent-output-injection
        chain = " → ".join(hit.chain + [hit.context])
        if hit.potential:
            findings.append(
                Finding(
                    rule_id="R2",
                    kind="input-injection",
                    message=(
                        f"Input '{hit.chain[0]}' of this "
                        f"{pipeline.flavor.replace('-', ' ')} is interpolated directly "
                        f"into a {hit.context} in '{hit.job.name}'. No caller in the "
                        "scanned tree passes untrusted data to it, but any caller "
                        "that does (a PR title, a branch name) gets command injection."
                    ),
                    remediation=(
                        "Route the input through env: (env: VALUE: ${{ inputs.x }}) "
                        'and reference "$VALUE" in the script.'
                    ),
                    file_path=pipeline.file_path,
                    line=hit.line,
                    key_path=hit.step.key_path
                    + (".run" if hit.context == "run" else ".with.script"),
                    job_name=hit.job.name,
                    step_name=hit.step.name,
                    base_severity=Severity.MEDIUM,
                    confidence=Confidence.LOW,
                    evidence=hit.snippet,
                    untrusted_reachable=hit.job.reachable_from_untrusted,
                )
            )
            continue
        from_input = bool(pipeline.tainted_inputs) and hit.chain[-1].startswith("inputs.")
        confident = from_input or bool(
            (hit.job.events if hit.job.events is not None else pipeline.trigger_events())
            & input_events
        )
        findings.append(
            Finding(
                rule_id="R2",
                kind="indirect-injection",
                message=(
                    f"Attacker-controllable data reaches a {hit.context} in job "
                    f"'{hit.job.name}' indirectly ({chain}). The intermediate value "
                    f"{hit.expression} is expanded into the script text before it runs, "
                    "so routing data through an output, env var or input does not "
                    "neutralize it."
                ),
                remediation=(
                    "Pass the intermediate value to the step through env: and reference "
                    'it as a quoted shell variable ("$VALUE"); never interpolate '
                    "${{ steps.*.outputs.* }} / ${{ env.* }} carrying untrusted data "
                    "into script text."
                ),
                file_path=pipeline.file_path,
                line=hit.line,
                key_path=hit.step.key_path + (".run" if hit.context == "run" else ".with.script"),
                job_name=hit.job.name,
                step_name=hit.step.name,
                base_severity=Severity.HIGH,
                confidence=Confidence.MEDIUM if confident else Confidence.LOW,
                evidence=f"{hit.snippet}  [{chain}]",
                untrusted_reachable=hit.job.reachable_from_untrusted,
            )
        )
    return findings


def _azure_step(pipeline: Pipeline, job_name: str, step: Step, job) -> list[Finding]:
    findings = []
    for hit in taint.azure_script_sinks(step):
        commit_message = hit.source == "Build.SourceVersionMessage"
        findings.append(
            Finding(
                rule_id="R2",
                kind="macro-injection",
                message=(
                    f"Predefined variable '{hit.source}' is macro-expanded "
                    f"({hit.expression}) into an inline script in job '{job_name}'. "
                    "Azure substitutes macros into the script text before it runs, and "
                    "a PR author controls this value (branch names may legally contain "
                    "$, ;, | and backticks)."
                ),
                remediation=(
                    "Read the value from the environment instead: Azure exposes it as "
                    f'an env var (e.g. "${hit.source.upper().replace(".", "_")}" in bash, '
                    f"$env:{hit.source.upper().replace('.', '_')} in PowerShell), always quoted."
                ),
                file_path=pipeline.file_path,
                line=hit.line,
                key_path=step.key_path,
                job_name=job_name,
                step_name=step.name,
                base_severity=Severity.HIGH,
                confidence=Confidence.HIGH if commit_message else Confidence.MEDIUM,
                evidence=hit.snippet,
                untrusted_reachable=job.reachable_from_untrusted,
            )
        )
    return findings


RUNNER_FILE_SINK_RE = re.compile(r"GITHUB_(ENV|OUTPUT|PATH)")


def _github_step(pipeline: Pipeline, job_name: str, step: Step, job) -> list[Finding]:
    findings = []
    sink_cache: dict[str, re.Match[str] | None] = {}  # one search per distinct line
    for hit in taint.github_run_sinks(step):
        if hit.snippet not in sink_cache:
            sink_cache[hit.snippet] = RUNNER_FILE_SINK_RE.search(hit.snippet)
        env_sink = sink_cache[hit.snippet]
        ctrl = taint.source_outsider_reachable(pipeline, job, hit.source)
        findings.append(
            Finding(
                rule_id="R2",
                kind="env-injection" if env_sink else "expression-injection",
                message=(
                    (
                        f"Untrusted context '{hit.source}' is written to "
                        f"$GITHUB_{env_sink.group(1)} in job '{job_name}'. Crafted "
                        "multi-line input can define arbitrary environment "
                        "variables or PATH entries for every later step "
                        "(runner-file injection)."
                    )
                    if env_sink
                    else (
                        f"Untrusted context '{hit.source}' is interpolated directly "
                        f"into a run script in job '{job_name}'. Its value is expanded "
                        "before the shell parses the line, so crafted input becomes "
                        "part of the command."
                    )
                ),
                remediation=GITHUB_REMEDIATION,
                file_path=pipeline.file_path,
                line=hit.line,
                key_path=step.key_path + ".run",
                job_name=job_name,
                step_name=step.name,
                base_severity=Severity.HIGH,
                confidence=capped_confidence(pipeline, Confidence.HIGH),
                evidence=hit.snippet,
                untrusted_reachable=job.reachable_from_untrusted and ctrl,
                source_controllable=ctrl,
            )
        )
    if step.uses and step.uses.name == "actions/github-script":
        script = str(step.with_.get("script", ""))
        for m in taint.GITHUB_EXPR_RE.finditer(script):
            if _is_bare_tojson(script, m):
                continue
            for source in taint.github_untrusted_sources(m.group(1)):
                ctrl = taint.source_outsider_reachable(pipeline, job, source)
                findings.append(
                    Finding(
                        rule_id="R2",
                        kind="script-injection",
                        message=(
                            f"Untrusted context '{source.rstrip('.')}' is interpolated "
                            f"into a github-script body in job '{job_name}' — the value "
                            "is pasted into JavaScript source before evaluation."
                        ),
                        remediation=(
                            "Read the value inside the script from the context object "
                            "(e.g. context.payload.issue.title) instead of template "
                            "interpolation."
                        ),
                        file_path=pipeline.file_path,
                        line=step.line,
                        key_path=step.key_path + ".with.script",
                        job_name=job_name,
                        step_name=step.name,
                        base_severity=Severity.HIGH,
                        confidence=capped_confidence(pipeline, Confidence.HIGH),
                        evidence=m.group(0)[:120],
                        untrusted_reachable=job.reachable_from_untrusted and ctrl,
                        source_controllable=ctrl,
                    )
                )
    return findings


def _gitlab_step(pipeline: Pipeline, job_name: str, step: Step, job) -> list[Finding]:
    findings = []
    for hit in taint.gitlab_script_sinks(step):
        findings.append(
            Finding(
                rule_id="R2",
                kind="variable-injection",
                message=(
                    f"MR-author-controlled variable {hit.expression} is expanded "
                    f"unquoted in a script line of job '{job_name}' — word "
                    "splitting and option injection are possible on crafted "
                    "titles/branch names."
                ),
                remediation=(
                    f'Always double-quote the expansion ("{hit.expression}") and '
                    "pass it as data, never build command text from it."
                ),
                file_path=pipeline.file_path,
                line=hit.line,
                key_path=step.key_path,
                job_name=job_name,
                step_name=step.name,
                base_severity=Severity.HIGH,
                confidence=capped_confidence(pipeline, Confidence.MEDIUM),
                evidence=hit.snippet,
                untrusted_reachable=job.reachable_from_untrusted,
            )
        )
    return findings


def _jenkins_step(pipeline: Pipeline, job_name: str, step: Step, job) -> list[Finding]:
    findings = []
    for hit in taint.jenkins_groovy_sinks(step):
        is_params = hit.source.startswith("params.")
        findings.append(
            Finding(
                rule_id="R2",
                kind="groovy-interpolation",
                message=(
                    f"'{hit.source}' is Groovy-interpolated into a double-quoted "
                    f"sh step in stage '{job_name}': the value is substituted into "
                    "the command string before the shell runs it (command "
                    "injection on attacker-controllable change-request values)."
                ),
                remediation=(
                    "Use a single-quoted Groovy string and read the value as a "
                    "shell environment variable (sh 'echo \"$CHANGE_TITLE\"'), so "
                    "the shell receives it as data."
                ),
                file_path=pipeline.file_path,
                line=hit.line,
                key_path=step.key_path,
                job_name=job_name,
                step_name=step.name,
                base_severity=Severity.HIGH,
                confidence=capped_confidence(
                    pipeline, Confidence.LOW if is_params else Confidence.MEDIUM
                ),
                evidence=hit.snippet,
                untrusted_reachable=job.reachable_from_untrusted,
            )
        )
    return findings


_TOJSON_RE = re.compile(r"\s*tojson\s*\(.*\)\s*", re.IGNORECASE | re.DOTALL)


def _is_bare_tojson(script: str, m: re.Match[str]) -> bool:
    """`${{ toJSON(x) }}` used as a bare JavaScript value (`const a = ${{ toJSON(x) }};`).

    toJSON emits a JSON literal, which is valid, inert JavaScript, so the value
    cannot break out. Inside quotes or a template literal it is not safe
    (`"${{ toJSON(x) }}"`, or `${...}` evaluated in a backtick string).
    """
    if not _TOJSON_RE.fullmatch(m.group(1)):
        return False
    before = script[: m.start()].rstrip()
    after = script[m.end() :].lstrip()
    if before.count("`") % 2:  # inside a template literal
        return False
    ok_before = not before or before[-1] in "=(,:[!?&|+"
    ok_after = not after or after[0] in ";,)]}\n"
    return ok_before and ok_after

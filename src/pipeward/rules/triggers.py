"""R1 — Dangerous triggers.

The pwn-request pattern: a privileged untrusted trigger (pull_request_target,
workflow_run, issue/comment events) combined with a checkout of PR-head code
hands secrets and a privileged token to attacker-controlled code. R1 findings
are exempt from trigger-context escalation because their base severity already
encodes the trigger context; instead, pwn-request is raised to CRITICAL by
core.risk when R2/R5 corroborate on the same job.
"""

from __future__ import annotations

import re

from pipeward.core.models import (
    Confidence,
    Finding,
    Job,
    Pipeline,
    RuleMeta,
    ScanConfig,
    Severity,
    Step,
)
from pipeward.platforms.azure_pipelines import is_self_hosted_pool
from pipeward.platforms.github_actions import (
    allows_unsafe_checkout,
    artifact_outside_workspace,
    checkout_protection,
    checkout_ref_from_step_output,
    is_artifact_download,
    is_checkout,
    is_manual_checkout,
    is_pr_head_checkout,
    is_self_hosted,
    job_events,
    persists_credentials,
)
from pipeward.rules.common import SECRETISH_NAME_RE, capped_confidence

RULES = [
    RuleMeta(
        rule_id="R1",
        name="Dangerous triggers",
        summary=(
            "Privileged workflows processing attacker-controllable input: "
            "pull_request_target/workflow_run/issue_comment jobs checking out "
            "PR-head code (pwn-request, incl. manual git/gh checkouts and "
            "allow-unsafe-pr-checkout), artifact downloads from untrusted runs "
            "(artifact poisoning), checkout credential persistence on "
            "PR-driven workflows, self-hosted runners/agents exposed to PRs, "
            "and MR-triggered pipelines touching protected credentials."
        ),
        fp_note=(
            "pull_request_target is legitimate for labeling/triage that never "
            "touches PR code — reachability to a checkout of PR head is what "
            "escalates. Verify the job actually uses the untrusted input."
        ),
    )
]


def check(pipeline: Pipeline, config: ScanConfig) -> list[Finding]:
    if pipeline.platform == "github":
        return _check_github(pipeline)
    if pipeline.platform == "gitlab":
        return _check_gitlab(pipeline)
    if pipeline.platform == "jenkins":
        return _check_jenkins(pipeline)
    if pipeline.platform == "azure":
        return _check_azure(pipeline)
    return []


CHECKOUT_GUARDED_EVENTS = {"pull_request_target", "workflow_run"}


def _pwn_finding(
    pipeline: Pipeline, job: Job, step: Step, events: list[str], confidence: Confidence, note: str
) -> Finding:
    return Finding(
        rule_id="R1",
        kind="pwn-request",
        message=(
            f"Job '{job.name}' runs on {'/'.join(events)} (secrets and a privileged "
            "token available) and checks out PR-head code — attacker-controlled code "
            "executes in a privileged context (pwn-request pattern)." + note
        ),
        remediation=(
            "Split the workflow: build/test untrusted PR code under the unprivileged "
            "pull_request event and pass results as data; keep privileged jobs from "
            "checking out or executing PR-head refs. For comment-triggered workflows, "
            "verify the commenter's repository permission (not author_association), "
            "pin the exact head SHA, and run without secrets."
        ),
        file_path=pipeline.file_path,
        line=step.line,
        key_path=step.key_path,
        job_name=job.name,
        step_name=step.name,
        base_severity=Severity.HIGH,
        confidence=confidence,
        evidence=f"trigger {'/'.join(events)} + checkout of PR head at step '{step.name}'",
        untrusted_reachable=not job.guard,
        escalatable=False,
    )


def _check_github(pipeline: Pipeline) -> list[Finding]:
    findings: list[Finding] = []
    privileged_all = {t.event for t in pipeline.untrusted_privileged_triggers()}
    input_events = {t.event for t in pipeline.triggers if t.untrusted_input}

    pwn_found = False
    for job in pipeline.jobs:
        events = sorted(job_events(pipeline, job) & privileged_all)
        if not events:
            continue
        guard_note = (
            f" The job is guarded by a {job.guard}; confidence is reduced, but verify "
            "the guard cannot be bypassed (and that the checked-out SHA cannot change "
            "after approval)."
            if job.guard
            else (
                f" The job sits behind a {job.approval_gate}; confidence is reduced."
                if job.approval_gate
                else ""
            )
        )
        for step in job.steps:
            if allows_unsafe_checkout(step):
                findings.append(
                    Finding(
                        rule_id="R1",
                        kind="unsafe-checkout-opt-in",
                        message=(
                            f"actions/checkout in job '{job.name}' sets "
                            "allow-unsafe-pr-checkout: true under "
                            f"{'/'.join(events)}, explicitly disabling GitHub's "
                            "protection against checking out fork code in privileged "
                            "workflows."
                        ),
                        remediation=(
                            "Remove allow-unsafe-pr-checkout. Process fork code in an "
                            "unprivileged pull_request workflow instead."
                        ),
                        file_path=pipeline.file_path,
                        line=step.line,
                        key_path=step.key_path + ".with.allow-unsafe-pr-checkout",
                        job_name=job.name,
                        step_name=step.name,
                        base_severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        evidence="allow-unsafe-pr-checkout: true",
                        untrusted_reachable=not job.guard,
                        escalatable=False,
                    )
                )
            head_checkout = is_pr_head_checkout(step, set(events), job)
            derived = not head_checkout and checkout_ref_from_step_output(step)
            if not (head_checkout or derived):
                continue
            pwn_found = True
            confidence = (
                Confidence.MEDIUM
                if (job.guard or job.approval_gate or derived)
                else Confidence.HIGH
            )
            note = guard_note
            if derived:
                note += (
                    " The checkout ref comes from an earlier step's output — the usual "
                    "shape of comment-triggered PR checkouts; confirm it resolves to "
                    "PR-head code."
                )
            if is_checkout(step) and set(events) <= CHECKOUT_GUARDED_EVENTS:
                protection = checkout_protection(step)
                if allows_unsafe_checkout(step):
                    note += " The platform fork-checkout protection is explicitly disabled."
                elif protection == "protected":
                    confidence = min(confidence, Confidence.MEDIUM)
                    note += (
                        " This actions/checkout version carries GitHub's 2026 "
                        "fork-checkout protection, which refuses fork code here at "
                        "run time — the job is currently blocked or broken rather than "
                        "exploitable, but any manual git checkout would bypass it."
                    )
                elif protection == "unprotected":
                    note += (
                        f" The pinned actions/checkout version ({step.uses.raw if step.uses else ''}) "
                        "predates GitHub's 2026 fork-checkout protection (v7.0.0, "
                        "backported to v6.1.0/v5.1.0/v4.4.0/v3.7.0/v2.8.0), so nothing "
                        "blocks the checkout."
                    )
            elif is_manual_checkout(step):
                note += (
                    " The checkout is done manually (git/gh), which bypasses "
                    "actions/checkout's platform protections entirely."
                )
            sub = _isolated_checkout_dir(job, step)
            if sub:
                confidence = min(confidence, Confidence.MEDIUM)
                note += (
                    f" PR code is checked out into the subdirectory '{sub}' and no later "
                    "step runs from it or calls a script inside it; if trusted tooling "
                    "only reads it as data this is not code execution, but verify that "
                    "nothing (build files, hooks, configs that run commands) executes "
                    "from it."
                )
            findings.append(_pwn_finding(pipeline, job, step, events, confidence, note))

    if privileged_all and not pwn_found:
        for t in pipeline.untrusted_privileged_triggers():
            if t.qualifiers.get("inherited_from"):
                continue  # reported on the calling workflow
            running = [j for j in pipeline.jobs if t.event in job_events(pipeline, j)]
            if pipeline.jobs and not running:
                continue  # every job filters this event out
            all_guarded = bool(running) and all(j.guard for j in running)
            policy_note = (
                " Since December 2026, GitHub blocks pull_request_target in public "
                "repositories unless an Actions event policy explicitly allows it."
                if t.event == "pull_request_target"
                else ""
            )
            findings.append(
                Finding(
                    rule_id="R1",
                    kind="dangerous-trigger",
                    message=(
                        f"Trigger '{t.event}' runs this workflow with secrets access "
                        "on attacker-controllable events. No PR-head checkout was "
                        "detected, but any future step that touches untrusted input "
                        "inherits this privileged context."
                        + (" Every job is guarded." if all_guarded else "")
                        + policy_note
                    ),
                    remediation=(
                        "Prefer the unprivileged pull_request event where possible; "
                        "otherwise scope permissions to the minimum and never check "
                        "out or execute PR-controlled content in this workflow."
                    ),
                    file_path=pipeline.file_path,
                    line=t.line,
                    key_path=f"on.{t.event}",
                    base_severity=Severity.HIGH,
                    confidence=Confidence.LOW if all_guarded else Confidence.MEDIUM,
                    evidence=f"on: {t.event}",
                    untrusted_reachable=not all_guarded,
                    escalatable=False,
                )
            )

    for job in pipeline.jobs:
        if "workflow_run" not in job_events(pipeline, job) or "workflow_run" not in privileged_all:
            continue
        for step in job.steps:
            if is_artifact_download(step):
                outside = artifact_outside_workspace(step)
                findings.append(
                    Finding(
                        rule_id="R1",
                        kind="artifact-poisoning",
                        message=(
                            f"Job '{job.name}' downloads artifacts inside a "
                            "workflow_run-triggered workflow. Artifacts produced "
                            "by the triggering (possibly fork PR) run are "
                            "attacker-controlled input; extracting or executing "
                            "them in this privileged context is the artifact-"
                            "poisoning pattern."
                            + (
                                " They are extracted outside the workspace, so they "
                                "cannot replace scripts the job runs; treat their "
                                "contents as untrusted data."
                                if outside
                                else ""
                            )
                        ),
                        remediation=(
                            "Treat downloaded artifacts as untrusted data: never "
                            "execute them, extract them outside the workspace, "
                            "validate structure/paths before use, and keep this "
                            "workflow's permissions minimal."
                        ),
                        file_path=pipeline.file_path,
                        line=step.line,
                        key_path=step.key_path,
                        job_name=job.name,
                        step_name=step.name,
                        base_severity=Severity.MEDIUM,
                        confidence=Confidence.LOW if outside else Confidence.MEDIUM,
                        evidence=f"workflow_run trigger + artifact download at step '{step.name}'",
                        untrusted_reachable=not job.guard,
                        escalatable=False,
                    )
                )

    for job in pipeline.jobs:
        if not (job_events(pipeline, job) & input_events):
            continue
        for step in job.steps:
            if persists_credentials(step):
                findings.append(
                    Finding(
                        rule_id="R1",
                        kind="credential-persistence",
                        message=(
                            f"actions/checkout in job '{job.name}' persists the "
                            "repository token on disk (the default: .git/config, or a "
                            "separate file under $RUNNER_TEMP since checkout v6) in a "
                            "workflow reachable from PR-driven events — later "
                            "steps and checked-out tooling can read it from disk."
                        ),
                        remediation=(
                            "Add 'persist-credentials: false' to the checkout "
                            "step unless a later step genuinely needs the "
                            "persisted token."
                        ),
                        file_path=pipeline.file_path,
                        line=step.line,
                        key_path=step.key_path,
                        job_name=job.name,
                        step_name=step.name,
                        base_severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        evidence="actions/checkout without persist-credentials: false",
                        untrusted_reachable=job.reachable_from_untrusted,
                        escalatable=False,
                    )
                )
        if is_self_hosted(job):
            findings.append(_self_hosted_finding(pipeline, job, "PR-driven events"))
    return findings


def _self_hosted_finding(pipeline: Pipeline, job: Job, what: str) -> Finding:
    return Finding(
        rule_id="R1",
        kind="self-hosted-pr",
        message=(
            f"Job '{job.name}' runs on a self-hosted runner/agent "
            f"({', '.join(job.runs_on)}) in a pipeline reachable from {what}. "
            "External code then runs on persistent infrastructure, where it can "
            "poison caches and tools used by later trusted jobs (persistence / "
            "lateral-movement risk)."
        ),
        remediation=(
            "Use ephemeral, hosted runners for PR-triggered work, or isolate PR "
            "jobs on a dedicated ephemeral runner group, and require approval for "
            "outside contributors."
        ),
        file_path=pipeline.file_path,
        line=job.line,
        key_path=job.key_path,
        job_name=job.name,
        base_severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        evidence=f"runs-on: {', '.join(job.runs_on)}",
        untrusted_reachable=job.reachable_from_untrusted,
        escalatable=False,
    )


def _check_azure(pipeline: Pipeline) -> list[Finding]:
    if not any(t.untrusted_input for t in pipeline.triggers):
        return []
    return [
        _self_hosted_finding(pipeline, job, "PR validation builds")
        for job in pipeline.jobs
        if is_self_hosted_pool(job)
    ]


def _check_gitlab(pipeline: Pipeline) -> list[Finding]:
    findings: list[Finding] = []
    for job in pipeline.jobs:
        if not job.reachable_from_untrusted:
            continue
        secretish = sorted(
            k for k in list(pipeline.env) + list(job.env) if SECRETISH_NAME_RE.search(k)
        )
        if secretish:
            findings.append(
                Finding(
                    rule_id="R1",
                    kind="mr-untrusted-context",
                    message=(
                        f"Job '{job.name}' runs on merge_request_event while the "
                        f"pipeline defines credential-looking variables "
                        f"({', '.join(secretish)}). MR-triggered jobs process "
                        "attacker-controllable input; exposing credentials to that "
                        "context is the exfiltration setup."
                    ),
                    remediation=(
                        "Mark sensitive variables as protected (branch-restricted) so "
                        "MR pipelines cannot read them, or split MR validation into a "
                        "job without credentials."
                    ),
                    file_path=pipeline.file_path,
                    line=job.line,
                    key_path=job.key_path,
                    job_name=job.name,
                    base_severity=Severity.MEDIUM,
                    confidence=capped_confidence(pipeline, Confidence.MEDIUM),
                    evidence=f"MR-triggered job + variables: {', '.join(secretish)}",
                    untrusted_reachable=True,
                    escalatable=False,
                )
            )
    return findings


def _check_jenkins(pipeline: Pipeline) -> list[Finding]:
    findings: list[Finding] = []
    untrusted = any(t.untrusted_privileged for t in pipeline.triggers)
    creds = sorted(k for k, v in pipeline.env.items() if str(v).startswith("credentials("))
    if untrusted and creds:
        job = pipeline.jobs[0] if pipeline.jobs else None
        findings.append(
            Finding(
                rule_id="R1",
                kind="pr-context-credentials",
                message=(
                    "Jenkinsfile binds credentials "
                    f"({', '.join(creds)}) while referencing change-request context "
                    "(CHANGE_*): multibranch PR builds expose these credentials to "
                    "jobs processing attacker-controllable input."
                ),
                remediation=(
                    "Move credential-using stages behind a trusted-branch condition "
                    "(when { not { changeRequest() } }) or a separate job that does "
                    "not build PR code."
                ),
                file_path=pipeline.file_path,
                line=job.line if job else 1,
                key_path=job.key_path if job else "",
                job_name=job.name if job else None,
                base_severity=Severity.MEDIUM,
                confidence=capped_confidence(pipeline, Confidence.MEDIUM),
                evidence=f"credentials bindings: {', '.join(creds)} + CHANGE_* context",
                untrusted_reachable=True,
                escalatable=False,
            )
        )
    return findings


def _isolated_checkout_dir(job: Job, step: Step) -> str:
    """The subdirectory an actions/checkout puts PR code in, when no later step
    in the job runs from it or references it ('' otherwise)."""
    if not is_checkout(step):
        return ""
    sub = str(step.with_.get("path", "") or "").strip().strip("/")
    if not sub or sub in (".", "./") or "${{" in sub:
        return ""
    mention = re.compile(rf"(?<![\w.-]){re.escape(sub)}(?![\w.-])")
    later = job.steps[job.steps.index(step) + 1 :] if step in job.steps else []
    for other in later:
        texts = [
            other.run or "",
            other.working_directory,
            other.uses.raw if other.uses else "",
            " ".join(str(v) for v in other.with_.values()),
        ]
        if any(mention.search(t) for t in texts):
            return ""
    return sub

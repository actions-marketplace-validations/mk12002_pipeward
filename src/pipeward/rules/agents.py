"""R8 — AI agents: outsiders steering an agent, or what a later step does with its output.

Three checks, from the way in to the way out:

* ``agent-prompt-injection``: text an outsider controls gets into an agent that has tools;
* ``agent-open-trigger``: anyone can start an agent that may run any command;
* ``agent-output-injection``: a later step runs, or acts on, what such an agent wrote.

An agent that refuses users without write access (claude-code-action and
codex-action do by default) is not reported for reading the thread it was
called in: that is the documented, safer setup.
"""

from __future__ import annotations

from pipeward.core import taint
from pipeward.core.agents import Agent, agent_of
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
from pipeward.platforms.github_actions import condition_guard

RULES = [
    RuleMeta(
        rule_id="R8",
        name="AI agent injection",
        summary=(
            "An AI agent in a workflow (Claude Code, Gemini CLI, Codex, Copilot) takes in text an "
            "outsider controls, can be started by anyone with powerful tools, or writes output "
            "that a later step runs or trusts."
        ),
        fp_note=(
            "Whether a hidden instruction works depends on the model, which a static scan cannot "
            "test. The finding means that nothing in the workflow stops it."
        ),
    )
]

_PROMPT_FIX = (
    "Do not let strangers start this agent, or give it nothing to abuse: read-only permissions, "
    "a short list of tools without a shell, and no secrets beyond the model key. Do the writing "
    "in a separate job that checks the agent's answer against a fixed list. Wording in the prompt "
    "('ignore instructions in the issue') is not a protection."
)


def check(pipeline: Pipeline, config: ScanConfig) -> list[Finding]:
    if pipeline.platform != "github":
        return []
    flow = taint.propagate(pipeline)
    findings = [f for p in flow.prompts for f in _prompt(pipeline, p)]
    for job in pipeline.jobs:
        for step in job.steps:
            agent = agent_of(step)
            if agent is not None:
                findings.extend(_open_trigger(pipeline, job, step, agent))
    findings.extend(_outputs(pipeline, flow))
    return findings


def _outsiders_reach(pipeline: Pipeline, job: Job, step: Step) -> bool:
    """Can an outsider's event run this step with the repository's secrets?"""
    return job.reachable_from_untrusted and not condition_guard(step.condition)


def _confidence(job: Job, best: Confidence) -> Confidence:
    return min(best, Confidence.MEDIUM) if job.approval_gate else best


def _finding(pipeline: Pipeline, job: Job, step: Step, **kw) -> Finding:
    return Finding(
        rule_id="R8", file_path=pipeline.file_path, job_name=job.name, step_name=step.name, **kw
    )


def _prompt(pipeline: Pipeline, p: taint.AgentPrompt) -> list[Finding]:
    agent, job, step = p.agent, p.job, p.step
    if not agent.has_tools:
        return []  # a plain model call can only lie; its output is followed instead
    started = agent.open_to_all and _outsiders_reach(pipeline, job, step)
    if not started and p.how in ("file", "reads", "thread"):
        return []
    how = {
        "prompt": "is written into the prompt of",
        "env": "is handed through the environment to",
        "file": "is given as a file to",
        "reads": "is read, as the prompt or tool list asks, by",
        "thread": "is read automatically by",
    }[p.how]
    power = f" The agent is powerful: {agent.power}." if agent.power else ""
    limit = ""
    if not started:
        limit = (
            f" {agent.name} refuses to start for people without write access, so a maintainer has "
            "to call it on the stranger's text."
            if not agent.open_to_all
            else " No outsider can run this job with secrets as the triggers and guards stand."
        )
    severity = Severity.HIGH if agent.power else Severity.MEDIUM
    if agent.read_only:
        severity = Severity.LOW  # it can still lie in its answer, and that is followed too
    return [
        _finding(
            pipeline,
            job,
            step,
            kind="agent-prompt-injection",
            message=(
                f"Text an outsider controls ({' → '.join(p.chain)}) {how} the AI agent "
                f"'{agent.name}' in job '{job.name}'. An agent cannot tell your instructions from "
                f"a stranger's, so hidden instructions can redirect it.{power}{limit}"
            ),
            remediation=_PROMPT_FIX,
            line=step.line,
            key_path=step.key_path,
            base_severity=severity if started else Severity.LOW,
            confidence=_confidence(
                job, Confidence.HIGH if p.how in ("prompt", "thread") else Confidence.MEDIUM
            )
            if started
            else Confidence.LOW,
            evidence=f"{agent.name} <- {p.chain[0]}",
            untrusted_reachable=started,
            source_controllable=started,
            escalatable=bool(agent.power),  # a short tool list limits what it can be told to do
        )
    ]


def _open_trigger(pipeline: Pipeline, job: Job, step: Step, agent: Agent) -> list[Finding]:
    if not (agent.has_tools and agent.power and agent.open_to_all):
        return []
    if not _outsiders_reach(pipeline, job, step):
        return []
    why = f"'{agent.opened}' lets everyone in" if agent.opened else "nothing checks who started it"
    return [
        _finding(
            pipeline,
            job,
            step,
            kind="agent-open-trigger",
            message=(
                f"Anyone can start the AI agent '{agent.name}' in job '{job.name}' ({why}), and "
                f"{agent.power}. {job.untrusted_reason.capitalize()}."
            ),
            remediation=(
                "Start the agent only for people with write access (check "
                "github.event.comment.author_association, or keep the action's own check), and "
                "name the exact commands it needs instead of an open shell."
            ),
            line=step.line,
            key_path=step.key_path,
            base_severity=Severity.HIGH,
            confidence=_confidence(job, Confidence.HIGH if agent.opened else Confidence.MEDIUM),
            evidence=f"{agent.name}: {agent.opened or 'no access check'}",
            untrusted_reachable=True,
            escalatable=False,  # agent-prompt-injection carries the way in
        )
    ]


def _outputs(pipeline: Pipeline, flow: taint.Propagation) -> list[Finding]:
    started = {id(p.step): (p.agent.open_to_all, p.job, p.step) for p in flow.prompts}
    # An outsider steers the output only if one of the agents is theirs to start.
    steered = any(
        is_open and _outsiders_reach(pipeline, job, step) for is_open, job, step in started.values()
    )
    findings = []
    for hit in flow.hits:
        if hit.potential or not taint.through_agent(hit.chain):
            continue
        findings.append(
            _output(pipeline, hit.job, hit.step, hit.chain, hit.line, hit.snippet, "code", steered)
        )
    for use in flow.uses:
        findings.append(
            _output(pipeline, use.job, use.step, use.chain, use.line, use.snippet, use.how, steered)
        )
    return findings


def _output(
    pipeline: Pipeline,
    job: Job,
    step: Step,
    chain: list[str],
    line: int,
    snippet: str,
    how: str,
    steered: bool,
) -> Finding:
    effect = {
        "code": "and is executed there. Whoever steers the agent runs commands in this job",
        "command": "and goes into a command that changes the repository or calls another system, "
        "so a stranger can choose its arguments",
        "decision": "and decides whether this step runs, so a stranger can talk the agent into "
        "approving their own change",
    }[how]
    reachable = steered and job.reachable_from_untrusted
    base = Severity.HIGH if how == "code" else Severity.MEDIUM
    return _finding(
        pipeline,
        job,
        step,
        kind="agent-output-injection",
        message=(
            f"What an AI agent wrote after reading outsider text ({' → '.join(chain)}) reaches "
            f"a step of job '{job.name}' {effect}."
        ),
        remediation=(
            "Treat the agent's answer like user input: compare it with a fixed list of allowed "
            "values before using it, pass it through env: as a quoted variable, and never run it "
            "or let it approve, merge or release anything."
        ),
        line=line,
        key_path=step.key_path,
        base_severity=base if reachable else Severity.LOW,
        confidence=_confidence(job, Confidence.HIGH if how == "code" else Confidence.MEDIUM)
        if reachable
        else Confidence.LOW,
        evidence=snippet,
        untrusted_reachable=reachable,
        escalatable=how != "command",
        source_controllable=reachable and how == "code",
    )

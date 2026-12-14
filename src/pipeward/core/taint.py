"""Lightweight untrusted-source → sink reachability analysis.

This is deliberately simple string/context analysis, not full dataflow:
it answers "does an attacker-controllable context value land *directly*
inside a shell command line?" versus the safe pattern of routing it
through ``env:`` and referencing it as a quoted shell variable.
Confidence on findings reflects this simplicity honestly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from portcullis.core.models import Job, Pipeline, Step

# --- GitHub Actions -----------------------------------------------------------
# Attacker-controllable context fields. Entries ending in "." are prefixes that
# cover a whole subtree (e.g. everything under github.event.pull_request.head).
GITHUB_UNTRUSTED_SOURCES: tuple[str, ...] = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.commits",
    "github.event.head_commit.",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.",
    "github.event.workflow_run.head_repository.",
    "github.event.workflow_run.pull_requests",
    "github.event.workflow_run.display_title",
    "github.event.pages.",
    "github.head_ref",
)

# Trusted context values commonly interpolated — never flagged.
GITHUB_TRUSTED_SOURCES: tuple[str, ...] = (
    "github.sha",
    "github.repository",
    "github.repository_owner",
    "github.actor",
    "github.ref",
    "github.run_id",
    "github.run_number",
    "github.event_name",
    "github.workspace",
)

GITHUB_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

# --- GitLab CI ----------------------------------------------------------------
# Variables whose value is controlled by the author of a merge request / commit.
GITLAB_UNTRUSTED_VARS: tuple[str, ...] = (
    "CI_MERGE_REQUEST_TITLE",
    "CI_MERGE_REQUEST_DESCRIPTION",
    "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
    "CI_COMMIT_MESSAGE",
    "CI_COMMIT_DESCRIPTION",
    "CI_COMMIT_TAG_MESSAGE",
    "CI_COMMIT_REF_NAME",
)

# --- Jenkins ------------------------------------------------------------------
# Multibranch-pipeline change-request environment (attacker-controllable on PRs).
JENKINS_UNTRUSTED_ENV: tuple[str, ...] = (
    "CHANGE_TITLE",
    "CHANGE_BRANCH",
    "CHANGE_AUTHOR",
    "CHANGE_AUTHOR_DISPLAY_NAME",
    "CHANGE_AUTHOR_EMAIL",
    "BRANCH_NAME",
)

JENKINS_INTERP_RE = re.compile(r"\$\{?\s*(?:env\.|params\.)?([A-Za-z_][A-Za-z0-9_]*)")


@dataclass(frozen=True)
class TaintHit:
    """One untrusted source observed reaching a sink."""

    expression: str  # the raw interpolated expression
    source: str  # which untrusted source matched
    line: int  # approximate file line of the sink
    snippet: str  # the sink line (inert evidence)


def _normalize(expr: str) -> str:
    return re.sub(r"\s+", "", expr).lower()


def github_untrusted_sources(expr: str) -> list[str]:
    """Untrusted GitHub context paths referenced anywhere in an expression.

    Substring matching intentionally catches wrapped forms such as
    ``format('{0}', github.event.issue.title)``.
    """
    norm = _normalize(expr)
    return [s for s in GITHUB_UNTRUSTED_SOURCES if s.rstrip(".") in norm and s in norm + "."]


def is_github_untrusted(expr: str) -> bool:
    return bool(github_untrusted_sources(expr))


def github_run_sinks(step: Step) -> list[TaintHit]:
    """Untrusted ``${{ }}`` expressions interpolated directly into a run script."""
    hits: list[TaintHit] = []
    for line_no, text in step.run_lines():
        for m in GITHUB_EXPR_RE.finditer(text):
            expr = m.group(1).strip()
            for source in github_untrusted_sources(expr):
                hits.append(TaintHit(expr, source.rstrip("."), line_no, text.strip()))
    return hits


def github_env_routed(step: Step) -> list[str]:
    """Untrusted sources safely routed through env: (the recommended pattern)."""
    sources: list[str] = []
    for value in step.env.values():
        for m in GITHUB_EXPR_RE.finditer(str(value)):
            sources.extend(s.rstrip(".") for s in github_untrusted_sources(m.group(1)))
    return sources


def _shell_var_occurrences(text: str, var: str) -> list[bool]:
    """Occurrences of $VAR / ${VAR} in a shell line → quoted-in-double-quotes flags.

    Occurrences inside single quotes are not expanded by the shell and are
    ignored. Returns one bool per expanding occurrence: True if it sits inside
    double quotes (safe from word-splitting/injection-adjacent behavior).
    """
    out: list[bool] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "$" and not in_single:
            rest = text[i + 1 :]
            if rest.startswith("{" + var + "}") or re.match(
                re.escape(var) + r"(?![A-Za-z0-9_])", rest
            ):
                out.append(in_double)
        i += 1
    return out


def gitlab_script_sinks(step: Step) -> list[TaintHit]:
    """MR-author-controlled variables expanded *unquoted* in a script line.

    Double-quoted expansion (``"$CI_MERGE_REQUEST_TITLE"``) is shell-safe and
    not reported; unquoted expansion allows word-splitting/option injection.
    """
    hits: list[TaintHit] = []
    for line_no, text in step.run_lines():
        for var in GITLAB_UNTRUSTED_VARS:
            for quoted in _shell_var_occurrences(text, var):
                if not quoted:
                    hits.append(TaintHit(f"${var}", var, line_no, text.strip()))
    return hits


def jenkins_groovy_sinks(step: Step) -> list[TaintHit]:
    """Untrusted change-request values Groovy-interpolated into a double-quoted sh.

    ``sh "echo ${env.CHANGE_TITLE}"`` interpolates the PR title into the shell
    command string *before* the shell runs — a command-injection sink. The
    single-quoted form leaves ``$VAR`` to the shell (env expansion, safe).
    """
    if step.shell != "groovy-double" or not step.run:
        return []
    hits: list[TaintHit] = []
    for line_no, text in step.run_lines():
        for m in re.finditer(r"\$\{\s*(env|params)\.([A-Za-z_][A-Za-z0-9_]*)[^}]*\}", text):
            scope, name = m.group(1), m.group(2)
            if scope == "env" and name in JENKINS_UNTRUSTED_ENV:
                hits.append(TaintHit(m.group(0), f"env.{name}", line_no, text.strip()))
            elif scope == "params":
                hits.append(TaintHit(m.group(0), f"params.{name}", line_no, text.strip()))
    return hits


# --- Azure Pipelines ------------------------------------------------------------
# Predefined variables carrying PR-author / pusher-controlled text. Macro syntax
# $(Var) and template expressions are substituted into the script *before* it
# runs, so these are command-injection sinks in inline scripts.
AZURE_UNTRUSTED_VARS: tuple[str, ...] = (
    "Build.SourceBranch",
    "Build.SourceBranchName",
    "Build.SourceVersionMessage",
    "System.PullRequest.SourceBranch",
    "System.PullRequest.SourceRepositoryURI",
    "Build.RequestedFor",
)
_AZURE_MACRO_RE = re.compile(r"\$\(\s*([A-Za-z0-9_.]+)\s*\)")
_AZURE_TEMPLATE_RE = re.compile(
    r"\$\{\{[^}]*variables(?:\[\s*'([A-Za-z0-9_.]+)'\s*\]|\.([A-Za-z0-9_]+))[^}]*\}\}"
)


def _azure_norm(name: str) -> str:
    return name.replace("_", ".").lower()


_AZURE_UNTRUSTED_NORM = {_azure_norm(v): v for v in AZURE_UNTRUSTED_VARS}


def azure_script_sinks(step: Step) -> list[TaintHit]:
    """Untrusted predefined variables macro-/template-expanded into a script."""
    hits: list[TaintHit] = []
    for line_no, text in step.run_lines():
        for m in _AZURE_MACRO_RE.finditer(text):
            source = _AZURE_UNTRUSTED_NORM.get(_azure_norm(m.group(1)))
            if source:
                hits.append(TaintHit(m.group(0), source, line_no, text.strip()))
        for m in _AZURE_TEMPLATE_RE.finditer(text):
            source = _AZURE_UNTRUSTED_NORM.get(_azure_norm(m.group(1) or m.group(2)))
            if source:
                hits.append(TaintHit(m.group(0), source, line_no, text.strip()))
    return hits


# --- GitHub Actions: propagation -------------------------------------------------
# Third-party actions whose outputs carry attacker-controllable text (changed
# file names, branch names, PR metadata). "*" = every output of the action.
TAINTED_ACTION_OUTPUTS: dict[str, tuple[str, ...]] = {
    "tj-actions/changed-files": ("*",),
    "tj-actions/branch-names": ("*",),
    "dorny/paths-filter": ("*",),
    "xt0rted/pull-request-comment-branch": ("*",),
    "peter-evans/find-comment": ("comment-body",),
    "actions-ecosystem/action-get-merged-pull-request": ("title", "body"),
    "8BitJonny/gh-get-current-pr": ("*",),
}

_GITHUB_FILE_WRITE_RE = re.compile(r">>\s*[\"']?\$\{?(GITHUB_OUTPUT|GITHUB_ENV)\}?[\"']?")
_KV_WRITE_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_-]*)(=|<<)(.*)")
_SHELL_VAR_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_REF_RE = re.compile(
    r"\b(?:(steps)\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)"
    r"|(needs)\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)"
    r"|(env)\.([A-Za-z0-9_]+)"
    r"|(inputs)\.([A-Za-z0-9_-]+))"
)


@dataclass
class IndirectHit:
    """Attacker-controlled data reaching a sink through an intermediate value."""

    job: Job
    step: Step
    expression: str
    chain: list[str]
    line: int
    snippet: str
    context: str  # "run" | "script"
    potential: bool = False  # only an unconfirmed input (composite/reusable callee)


@dataclass
class CallTaint:
    """A local reusable workflow / composite action called with tainted inputs."""

    target: str  # the uses: reference, e.g. ./.github/workflows/build.yml
    input_name: str
    chain: list[str]
    job: Job
    line: int


@dataclass
class _Ctx:
    env: dict[str, list[str]] = field(default_factory=dict)
    step_out: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    step_all: dict[str, list[str]] = field(default_factory=dict)
    needs_out: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    inputs: dict[str, list[str]] = field(default_factory=dict)


def _expr_chain(expr: str, ctx: _Ctx, direct: bool = True) -> list[str] | None:
    """Taint chain for one ${{ }} expression body, or None if clean."""
    if direct:
        sources = github_untrusted_sources(expr)
        if sources:
            return [sources[0].rstrip(".")]
    for m in _REF_RE.finditer(expr):
        if m.group(1):
            key = (m.group(2), m.group(3))
            if key in ctx.step_out:
                return ctx.step_out[key] + [f"steps.{key[0]}.outputs.{key[1]}"]
            if m.group(2) in ctx.step_all:
                return ctx.step_all[m.group(2)] + [f"steps.{key[0]}.outputs.{key[1]}"]
        elif m.group(4):
            key = (m.group(5), m.group(6))
            if key in ctx.needs_out:
                return ctx.needs_out[key] + [f"needs.{key[0]}.outputs.{key[1]}"]
        elif m.group(7):
            if m.group(8) in ctx.env:
                return ctx.env[m.group(8)] + [f"env.{m.group(8)}"]
        elif m.group(9):
            if m.group(10) in ctx.inputs:
                return ctx.inputs[m.group(10)] + [f"inputs.{m.group(10)}"]
    return None


def _text_chain(text: str, ctx: _Ctx, shell_vars: dict[str, list[str]]) -> list[str] | None:
    for m in GITHUB_EXPR_RE.finditer(text):
        chain = _expr_chain(m.group(1), ctx)
        if chain:
            return chain
    for m in _SHELL_VAR_RE.finditer(text):
        if m.group(1) in shell_vars:
            return shell_vars[m.group(1)] + [f"${m.group(1)}"]
    return None


def _topo_jobs(pipeline: Pipeline) -> list[Job]:
    by_name = {j.name: j for j in pipeline.jobs}
    order: list[Job] = []
    seen: set[str] = set()

    def visit(job: Job, stack: frozenset[str]) -> None:
        if job.name in seen or job.name in stack:
            return
        for dep in job.needs:
            if dep in by_name:
                visit(by_name[dep], stack | {job.name})
        seen.add(job.name)
        order.append(job)

    for job in pipeline.jobs:
        visit(job, frozenset())
    return order


def github_propagation(pipeline: Pipeline) -> tuple[list[IndirectHit], list[CallTaint]]:
    """Follow untrusted data through intermediate values to shell sinks.

    Tracks, in step order within each job and in `needs` order across jobs:
    step outputs written via $GITHUB_OUTPUT, environment written via
    $GITHUB_ENV, env: values, job outputs → needs.*.outputs, outputs of
    actions known to emit attacker-controlled text, and inputs a caller in the
    scanned tree feeds with untrusted data. A sink is a `${{ }}` reference to
    such a value inside a run script or github-script body. Direct untrusted
    references are left to the direct-sink rules and not double-reported.
    """
    hits: list[IndirectHit] = []
    calls: list[CallTaint] = []
    job_outputs: dict[tuple[str, str], list[str]] = {}
    callee_inputs = {
        name: [origin, f"caller input '{name}'"] for name, origin in pipeline.tainted_inputs.items()
    }
    potential_inputs = (
        set(pipeline.inputs) - set(callee_inputs)
        if pipeline.flavor in ("composite-action", "reusable-workflow")
        else set()
    )

    for job in _topo_jobs(pipeline):
        ctx = _Ctx(inputs=dict(callee_inputs))
        ctx.needs_out = {k: v for k, v in job_outputs.items() if k[0] in job.needs}
        for scope in (pipeline.env, job.env):
            for name, value in scope.items():
                chain = _text_chain(str(value), ctx, {})
                if chain:
                    ctx.env[name] = chain

        for step in job.steps:
            shell_vars = dict(ctx.env)
            for name, value in step.env.items():
                chain = _text_chain(str(value), ctx, {})
                if chain:
                    shell_vars[name] = chain

            sink_texts: list[tuple[int, str, str]] = [(ln, t, "run") for ln, t in step.run_lines()]
            if step.uses and step.uses.name == "actions/github-script":
                sink_texts.append((step.line, str(step.with_.get("script", "")), "script"))
            for line_no, text, context in sink_texts:
                for m in GITHUB_EXPR_RE.finditer(text):
                    expr = m.group(1)
                    if github_untrusted_sources(expr):
                        continue  # direct: reported by R2 expression-injection
                    chain = _expr_chain(expr, ctx, direct=False)
                    if chain:
                        hits.append(
                            IndirectHit(
                                job, step, m.group(0), chain, line_no, text.strip(), context
                            )
                        )
                        continue
                    for im in re.finditer(r"\binputs\.([A-Za-z0-9_-]+)", expr):
                        if im.group(1) in potential_inputs:
                            hits.append(
                                IndirectHit(
                                    job,
                                    step,
                                    m.group(0),
                                    [f"inputs.{im.group(1)}"],
                                    line_no,
                                    text.strip(),
                                    context,
                                    potential=True,
                                )
                            )
                            break

            # writes to $GITHUB_OUTPUT / $GITHUB_ENV taint later references
            for _line_no, text in step.run_lines():
                w = _GITHUB_FILE_WRITE_RE.search(text)
                if not w:
                    continue
                body = text[: w.start()]
                body = re.sub(r"^\s*(echo|printf)\s+(-[a-z]+\s+)?", "", body).strip().strip("'\"")
                kv = _KV_WRITE_RE.match(body)
                if not kv:
                    continue
                chain = _text_chain(kv.group(3), ctx, shell_vars)
                if not chain:
                    continue
                if w.group(1) == "GITHUB_OUTPUT" and step.id:
                    ctx.step_out[(step.id, kv.group(1))] = chain
                elif w.group(1) == "GITHUB_ENV":
                    ctx.env[kv.group(1)] = chain

            if step.uses and step.id:
                names = TAINTED_ACTION_OUTPUTS.get(step.uses.name)
                if names:
                    origin = [f"{step.uses.name} outputs (attacker-influenced names/text)"]
                    if "*" in names:
                        ctx.step_all[step.id] = origin
                    else:
                        for n in names:
                            ctx.step_out[(step.id, n)] = origin

            if step.uses and step.uses.is_local:
                for name, value in step.with_.items():
                    chain = _text_chain(str(value), ctx, {})
                    if chain:
                        calls.append(CallTaint(step.uses.name, name, chain, job, step.line))

        for name, value in job.outputs.items():
            chain = _text_chain(str(value), ctx, {})
            if chain:
                job_outputs[(job.name, name)] = chain
    return hits, calls

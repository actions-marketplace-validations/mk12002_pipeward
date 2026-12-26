"""Lightweight untrusted-source → sink reachability analysis.

This is deliberately simple string/context analysis, not full dataflow:
it answers "does an attacker-controllable context value land *directly*
inside a shell command line?" versus the safe pattern of routing it
through ``env:`` and referencing it as a quoted shell variable.
Confidence on findings reflects this simplicity honestly.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from pipeward.core.agents import NAMES_THREAD_RE, READS_THREAD_RE, Agent, agent_of, agent_text
from pipeward.core.models import Job, Pipeline, Step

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
    "github.event.issue.labels",
    "github.event.pull_request.labels",
    "github.event.label.name",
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

# An opening that is followed by another one is skipped at once. With a plain `.*?`, each of
# many openings without an end would be searched to the end of the text (quadratic time).
GITHUB_EXPR_RE = re.compile(r"\$\{\{((?:(?!\$\{\{).)*?)\}\}", re.DOTALL)

# --- GitLab CI ----------------------------------------------------------------
# Variables whose value is controlled by the author of a merge request / commit.
GITLAB_UNTRUSTED_VARS: tuple[str, ...] = (
    "CI_MERGE_REQUEST_TITLE",
    "CI_MERGE_REQUEST_DESCRIPTION",
    "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
    "CI_COMMIT_MESSAGE",
    "CI_COMMIT_TITLE",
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


# Leaf fields under an untrusted subtree whose values GitHub types as numbers,
# booleans, hex SHAs, opaque ids or timestamps: an outsider cannot put shell or
# script syntax in them (e.g. pull_request.head.repo.fork, head.sha).
_SAFE_LEAF_RE = re.compile(
    r"\.(?:sha|head_sha|id|node_id|number|fork|private|archived|disabled|size"
    r"|[a-z_]+_count|created_at|updated_at|pushed_at|timestamp)$"
    # GitHub restricts account and repository names to [A-Za-z0-9._-].
    r"|\.(?:repo|head_repository|repository)\.(?:full_name|name)$"
    r"|\.(?:owner|user|sender)\.login$"
    # URLs built only from name-constrained owner/repo components.
    r"|\.(?:clone_url|html_url|git_url|ssh_url|svn_url|url)$"
)
_CONTEXT_PATH_RE = re.compile(r"[a-z_][a-z0-9_-]*(?:\.[a-z0-9_*-]+|\[[^\]]*\])+")


# Functions whose result is a boolean or a hash: the text they read cannot
# survive into the interpolated value.
_INERT_FUNC_RE = re.compile(
    r"^(?:contains|startswith|endswith|hashfiles|success|failure|always|cancelled)\s*\(",
    re.IGNORECASE,
)
_CALL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*\s*\(")
_LITERAL_RE = re.compile(r"^(?:'(?:[^']|'')*'|-?\d+(?:\.\d+)?|true|false|null)$", re.IGNORECASE)


def expression_value_terms(expr: str) -> list[str]:
    """The sub-expressions whose text can become the *value* of ``expr``.

    GitHub's ``&&`` and ``||`` return one of their operands, not a boolean:
    ``a && b`` is ``b`` when ``a`` is truthy, and ``a || b`` is whichever comes
    first and is truthy. So in ``cond && github.head_ref`` the branch name is
    the value, while the condition only decides whether it is used.
    Comparisons, negations, boolean functions and literals carry no text.
    """
    e = expr.strip()
    while e.startswith("(") and _top_level_call_is_whole(e):
        e = e[1:-1].strip()
    ors = split_top_level_expr(e, "||")
    if len(ors) > 1:
        return [term for part in ors for term in expression_value_terms(part)]
    ands = split_top_level_expr(e, "&&")
    if len(ands) > 1:
        return expression_value_terms(ands[-1])
    if not e or e.startswith("!") or _LITERAL_RE.match(e):
        return []
    if any(len(split_top_level_expr(e, op)) > 1 for op in ("==", "!=", "<", ">")):
        return []
    if _CALL_RE.match(e) and _top_level_call_is_whole(e):
        if _INERT_FUNC_RE.match(e):
            return []
        args = split_top_level_expr(e[e.index("(") + 1 : -1], ",")
        terms = [term for arg in args for term in expression_value_terms(arg)]
        if e[: e.index("(")].strip().lower() == "tojson":
            # Serializing an object writes out every field in it.
            return [f"{t}.*" if _holds_untrusted(t) else t for t in terms]
        return terms
    return [e]


def _path(term: str) -> str:
    """``github.event['issue'] [ 'title' ]`` in the dotted spelling."""
    return re.sub(r"\['([a-z0-9_-]+)'\]", r".\1", _normalize(term))


def _holds_untrusted(term: str) -> bool:
    """Is this an object with an untrusted field somewhere inside it?"""
    prefix = _path(term) + "."
    return any(s.startswith(prefix) and s != prefix for s in GITHUB_UNTRUSTED_SOURCES)


def expression_result_is_inert(expr: str) -> bool:
    """True when an expression's *value* cannot carry attacker text, even though
    it references an untrusted field: a pure comparison/boolean (``x == 'a'``,
    ``contains(title, 'z')``) or a ternary whose value branches are all literals
    (``head_ref == 'main' && 'critical' || 'pr'``)."""
    return not expression_value_terms(expr)


def split_top_level_expr(expr: str, op: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth, i, instr = 0, 0, False
    while i < len(expr):
        ch = expr[i]
        if ch == "'":
            instr = not instr
        if not instr:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif depth == 0 and expr.startswith(op, i):
                parts.append("".join(buf))
                buf = []
                i += len(op)
                continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _top_level_call_is_whole(e: str) -> bool:
    """True if `e` is a single function call spanning the whole expression."""
    open_at = e.find("(")
    if open_at < 0 or not e.endswith(")"):
        return False
    depth, instr = 0, False
    for i in range(open_at, len(e)):
        if e[i] == "'":
            instr = not instr
        if instr:
            continue
        depth += e[i] == "("
        depth -= e[i] == ")"
        if depth == 0 and i < len(e) - 1:
            return False
    return True


def github_untrusted_sources(expr: str) -> list[str]:
    """Untrusted GitHub context paths referenced anywhere in an expression.

    Each context path in the expression is checked on its own, so wrapped
    forms such as ``format('{0}', github.event.issue.title)`` are caught,
    while typed leaves of an untrusted subtree (``...head.repo.fork``,
    ``...head.sha``, ``pull_requests[0].number``) are not. Only the parts that
    can become the value count: a path read by a comparison or used as a
    condition yields nothing. ``github.event.issue['title']`` is the same path
    as the dotted form, and ``toJSON(github.event.issue)`` carries every field
    of the object, so it is reported under the object's own name.
    """
    norm = " ".join(_path(term) for term in expression_value_terms(expr))
    found: list[str] = []
    for m in _CONTEXT_PATH_RE.finditer(norm):
        path = re.sub(r"\[[^\]]*\]", "", m.group(0))
        if path.endswith(".*") and _holds_untrusted(path[:-2]):
            found.append(path[:-2])
            continue
        for s in GITHUB_UNTRUSTED_SOURCES:
            if s in found:
                continue
            exact = path == s.rstrip(".")
            under = path.startswith(s if s.endswith(".") else s + ".")
            if not (exact or under):
                continue
            if under and _SAFE_LEAF_RE.search(path):
                continue
            found.append(s)
    return found


def is_github_untrusted(expr: str) -> bool:
    return bool(github_untrusted_sources(expr))


# Branch-filter glob metacharacters; a pattern free of these is an exact name.
_GLOB_CHARS = frozenset("*?[]!+")
# Payloads that exist only on a `push` event (which requires write access).
_PUSH_PAYLOAD_RE = re.compile(r"github\.event\.(?:head_commit|commits)\b")
# Label names: free text, but only someone with triage access can set them.
_LABEL_RE = re.compile(r"github\.event\.(?:label\.|(?:issue|pull_request)\.labels)")


def _workflow_run_head_branch_pinned(pipeline: Pipeline) -> bool:
    """True when every ``workflow_run`` trigger restricts the upstream run to an
    exact (non-glob) ``branches:`` list, so ``workflow_run.head_branch`` can only
    equal one of those constant names and cannot also carry an injection payload."""
    runs = [t for t in pipeline.triggers if t.event == "workflow_run"]
    if not runs:
        return False
    for t in runs:
        branches = t.qualifiers.get("branches")
        if not branches:
            return False  # unfiltered head_branch is free
        patterns = [b.strip() for b in branches.splitlines() if b.strip()]
        if not patterns or any(c in p for p in patterns for c in _GLOB_CHARS):
            return False
    return True


def source_outsider_reachable(pipeline: Pipeline, job: Job, source: str) -> bool:
    """Whether a (syntactically untrusted) source can actually be controlled by
    an *outside* attacker, given the events that reach ``job`` and the
    ``workflow_run`` filters. This governs reachability only; the source stays
    untrusted. Covers four payload subtleties that otherwise over-report:

    - ``github.event.head_commit.*`` / ``github.event.commits`` exist only on a
      ``push`` event, which an outsider cannot trigger (push needs write access);
    - ``github.event.workflow_run.pull_requests`` is empty for fork pull requests
      (populated only for same-repo PRs, i.e. write access);
    - ``github.event.workflow_run.head_branch`` is pinned to a constant when the
      ``workflow_run`` trigger has an exact ``branches:`` filter;
    - label names are free text, but creating or applying a label needs triage access.
    """
    s = source.strip().lower().rstrip(".")
    if _PUSH_PAYLOAD_RE.match(s):
        untrusted = {
            t.event for t in pipeline.triggers if t.untrusted_privileged or t.untrusted_input
        }
        reaching = job.events if job.events is not None else pipeline.trigger_events()
        if "push" not in (untrusted & reaching):
            return False
    if s.startswith("github.event.workflow_run.pull_requests"):
        return False
    if _LABEL_RE.match(s):
        return False
    if s == "github.event.workflow_run.head_branch" and _workflow_run_head_branch_pinned(pipeline):
        return False
    return True


# A heredoc opener: `<<`/`<<-` then an optionally quoted/backslashed delimiter.
_HEREDOC_RE = re.compile(r"<<[-]?\s*(?P<q>[\'\"\\]?)(?P<d>[A-Za-z_][A-Za-z0-9_]*)")


def _quoted_heredoc_body_lines(lines: list[str]) -> set[int]:
    """Indices (into `lines`) that sit inside a *quoted* heredoc body
    (single/double-quoted or backslash-escaped delimiter), where the shell performs no
    expansion, so an interpolated value is inert data, not a command."""
    inside: set[int] = set()
    delim: str | None = None
    quoted = False
    for i, line in enumerate(lines):
        if delim is not None:
            if line.strip() == delim:
                delim = None
            elif quoted:
                inside.add(i)
            continue
        m = _HEREDOC_RE.search(line)
        if m:
            delim = m.group("d")
            quoted = bool(m.group("q"))
    return inside


def github_run_sinks(step: Step) -> list[TaintHit]:
    """Untrusted ``${{ }}`` expressions interpolated directly into a run script.

    Interpolations inside a quoted heredoc body are skipped: the shell never
    parses that text, so it becomes inert data rather than a command. (An
    *unquoted* heredoc still expands, so it is not skipped.)
    """
    hits: list[TaintHit] = []
    numbered = list(step.run_lines())
    skip = _quoted_heredoc_body_lines([t for _, t in numbered])
    for idx, (line_no, text) in enumerate(numbered):
        if idx in skip:
            continue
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
    """Occurrences of $VAR / ${VAR} in a shell line → "safe" flags.

    Occurrences inside single quotes are not expanded by the shell and are
    ignored. Returns one bool per expanding occurrence: True if it is safe from
    word splitting and globbing, i.e. inside double quotes or inside a bash
    ``[[ … ]]`` test (where the shell performs neither).
    """
    out: list[bool] = []
    in_single = False
    in_double = False
    test_depth = 0
    braced = "{" + var + "}"
    bare = re.compile(re.escape(var) + r"(?![A-Za-z0-9_])")
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif in_single or in_double:
            if (
                ch == "$"
                and in_double
                and (text.startswith(braced, i + 1) or bare.match(text, i + 1))
            ):
                out.append(True)
        elif text.startswith("[[", i) and (i == 0 or text[i - 1] in " \t;&|(!"):
            test_depth += 1
            i += 1
        elif text.startswith("]]", i) and test_depth:
            test_depth -= 1
            i += 1
        elif ch == "$" and (text.startswith(braced, i + 1) or bare.match(text, i + 1)):
            out.append(test_depth > 0)
        i += 1
    return out


_REPARSE_RE = re.compile(r"(?:^|[\s;&|(])(?:eval|(?:ba|da|z)?sh\s+-[a-z]*c)\s")


def gitlab_script_sinks(step: Step) -> list[TaintHit]:
    """MR-author-controlled variables expanded *unquoted* in a script line.

    Double-quoted expansion (``"$CI_MERGE_REQUEST_TITLE"``) is shell-safe and
    not reported; unquoted expansion allows word-splitting/option injection.
    Quotes do not help where the line is parsed a second time, as in
    ``eval "echo $CI_COMMIT_TITLE"`` or ``sh -c "..."``.
    """
    hits: list[TaintHit] = []
    for line_no, text in step.run_lines():
        reparsed = bool(_REPARSE_RE.search(text))
        for var in GITLAB_UNTRUSTED_VARS:
            for quoted in _shell_var_occurrences(text, var):
                if reparsed or not quoted:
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
    # `<filter>` and `<filter>_count` are true/false and numbers; only the
    # changed-file list (`<filter>_files`) carries PR-controlled names.
    "dorny/paths-filter": ("*_files",),
    "xt0rted/pull-request-comment-branch": ("*",),
    "peter-evans/find-comment": ("comment-body",),
    "actions-ecosystem/action-get-merged-pull-request": ("title", "body"),
    "8bitjonny/gh-get-current-pr": ("*",),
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
class AgentPrompt:
    """An AI agent that takes in text an outsider controls."""

    job: Job
    step: Step
    agent: Agent
    chain: list[str]
    how: str  # "prompt" | "env" | "file" | "reads" | "thread"


@dataclass
class AgentUse:
    """A later step that acts on what an agent wrote, without interpolating it."""

    job: Job
    step: Step
    chain: list[str]
    line: int
    snippet: str
    how: str  # "code" | "command" | "decision"


@dataclass
class Propagation:
    hits: list[IndirectHit] = field(default_factory=list)
    calls: list[CallTaint] = field(default_factory=list)
    prompts: list[AgentPrompt] = field(default_factory=list)
    uses: list[AgentUse] = field(default_factory=list)


AGENT_MARK = "AI agent "


def through_agent(chain: list[str]) -> bool:
    """Did this data pass through an agent on its way?"""
    return any(part.startswith(AGENT_MARK) for part in chain)


# A command that acts on the repository, a release or the network. Posting the
# text as a comment or a summary is what agents are for, so that is left out.
_ACTS_RE = re.compile(
    r"\bgh\s+(?:pr\s+(?:merge|review|edit|close|create|checkout)|issue\s+(?:edit|close|create|transfer)"
    r"|release\b|workflow\s+run|api\b|label\b)"
    r"|\bgit\s+(?:push|commit|checkout|switch|apply|am|tag|merge)\b|\b(?:npm|pnpm|yarn)\s+publish\b"
    r"|\b(?:curl|wget|kubectl|terraform|docker|aws|gcloud|az)\s"
)
_RUNS_TEXT_RE = re.compile(
    r"\beval\s|\b(?:ba|z)?sh\s+-c\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\bsource\s"
)
_SERIOUS_STEP_RE = re.compile(
    r"\bgh\s+pr\s+(?:merge|review\b.*--approve)|\bgh\s+(?:release|workflow)\b|\bgit\s+push\b"
    r"|\bpublish\b|\bdeploy\b|\b(?:auto-?merge|automerge|auto-?approve)\b",
    re.IGNORECASE,
)
_ASSIGN_CMD_RE = re.compile(
    r"^\s*(?:export\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]*)=[\"']?\$\(", re.MULTILINE
)


@dataclass
class _Ctx:
    env: dict[str, list[str]] = field(default_factory=dict)
    step_out: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    step_all: dict[str, list[str]] = field(default_factory=dict)
    # step id -> (origin, output-name glob patterns such as "*_files")
    step_glob: dict[str, tuple[list[str], tuple[str, ...]]] = field(default_factory=dict)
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
            glob = ctx.step_glob.get(m.group(2))
            if glob and any(fnmatch.fnmatchcase(key[1], pat) for pat in glob[1]):
                return glob[0] + [f"steps.{key[0]}.outputs.{key[1]}"]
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


_THREAD_EVENTS = frozenset(
    {
        "issues",
        "issue_comment",
        "discussion",
        "discussion_comment",
        "pull_request",
        "pull_request_target",
        "pull_request_review",
        "pull_request_review_comment",
    }
)


# Saving the thread to a file: `gh issue view ... > issue.json`, `jq ... "$GITHUB_EVENT_PATH" > x`.
_SAVES_THREAD_RE = re.compile(
    r"\bgh\s+(?:issue|pr)\s+(?:view|diff|list)\b|\bgh\s+api\b[^\n]*\b(?:issues|pulls|comments)\b"
    r"|\bGITHUB_EVENT_PATH\b"
)
_REDIRECT_RE = re.compile(r"(?<![0-9&>])>>?\s*[\"']?(\$\{?\w+\}?|[\w./-]+)")


def _thread_files(step: Step) -> dict[str, list[str]]:
    """Files in which this script saves an issue, a pull request or its comments."""
    script = re.sub(r"\\\r?\n\s*", " ", step.run or "")
    if not _SAVES_THREAD_RE.search(script):
        return {}
    names = dict(re.findall(r"^\s*(\w+)=[\"']?([\w./-]+)[\"']?\s*$", script, re.MULTILINE))
    files: dict[str, list[str]] = {}
    for m in _SAVES_THREAD_RE.finditer(script):
        # The redirect belongs to the same command, which may run over several lines of jq.
        rest = script[m.end() : m.end() + 1500]
        target = _REDIRECT_RE.search(rest)
        if not target:
            continue
        name = target.group(1)
        if name.startswith("$"):
            name = names.get(name.strip("${}"), "")
        name = name.rsplit("/", 1)[-1]
        if name and name != "null":
            what = m.group(0).split("$")[-1]
            files[name] = [f"the issue or pull request, saved with '{what}' to {name}"]
    return files


def _agent_intake(
    pipeline: Pipeline,
    job: Job,
    step: Step,
    agent: Agent,
    ctx: _Ctx,
    shell_vars: dict[str, list[str]],
    files: dict[str, list[str]],
) -> tuple[list[str], str] | None:
    """How outsider text gets into this agent: (chain, how), or None."""
    prompt = "\n".join(str(step.with_.get(name) or "") for name in agent.prompts)
    text = step.run or "" if agent.cli else prompt
    for m in GITHUB_EXPR_RE.finditer(text):
        chain = _expr_chain(m.group(1), ctx)
        if chain and source_outsider_reachable(pipeline, job, chain[0]):
            return chain, "prompt"
    for name, chain in shell_vars.items():
        # A script expands $NAME itself; an agent action's prompt can name the variable.
        used = rf"\$\{{?{re.escape(name)}\b" if agent.cli else rf"\b{re.escape(name)}\b"
        if re.search(used, text) and source_outsider_reachable(pipeline, job, chain[0]):
            return [*chain, f"${name}"], "prompt" if agent.cli else "env"
    if not agent.has_tools:
        return None
    events = job.events if job.events is not None else pipeline.trigger_events()
    outsider = {t.event for t in pipeline.triggers if t.untrusted_input}
    if not (set(events) & outsider & _THREAD_EVENTS):
        return None
    for name, chain in files.items():
        if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", agent_text(step)):
            return chain, "file"
    reads = READS_THREAD_RE.search(agent_text(step))
    if reads:
        return [f"the issue or pull request, read with '{reads.group(0).strip()}'"], "reads"
    named = NAMES_THREAD_RE.search(text)
    if named:
        return [f"the issue or pull request that '{named.group(0)}' points to"], "reads"
    if agent.reads_thread and agent.opened:
        return ["the issue or pull request and its comments"], "thread"
    return None


def _taint_agent_outputs(
    step: Step, agent: Agent, chain: list[str], ctx: _Ctx, shell_vars: dict[str, list[str]]
) -> None:
    """Whoever steers the agent steers what it writes."""
    chain = [*chain, f"{AGENT_MARK}'{agent.name}'"]
    if not agent.cli:
        if step.id:
            for name in agent.outputs:
                ctx.step_out[(step.id, name)] = chain
        return
    for m in _ASSIGN_CMD_RE.finditer(step.run or ""):
        shell_vars[m.group(1)] = chain
    if step.id and "GITHUB_OUTPUT" in (step.run or ""):
        for m in re.finditer(
            r"(?:echo|printf)\s+(?:-\w+\s+)?[\"']?([A-Za-z_][\w-]*)(<<|=)([^\n]*)", step.run or ""
        ):
            if m.group(2) == "<<" or "$" in m.group(3):
                ctx.step_out.setdefault((step.id, m.group(1)), chain)


def _agent_uses(
    job: Job, step: Step, ctx: _Ctx, shell_vars: dict[str, list[str]], job_chain: list[str] | None
) -> list[AgentUse]:
    """Later steps that act on an agent's words: as code, in a command, or as a decision."""
    found: list[AgentUse] = []
    tainted = {n: c for n, c in shell_vars.items() if through_agent(c)}
    for name, chain in tainted.items():
        ref = re.compile(rf"\$\{{?{re.escape(name)}\b")
        for line_no, text in step.run_lines():
            if not ref.search(text):
                continue
            how = "code" if _RUNS_TEXT_RE.search(text) else ""
            how = how or ("command" if _ACTS_RE.search(text) else "")
            if how:
                found.append(AgentUse(job, step, [*chain, f"${name}"], line_no, text.strip(), how))
                break
    serious = " ".join([step.run or "", step.uses.name if step.uses else "", step.name])
    if _SERIOUS_STEP_RE.search(serious) and not found:
        own = _expr_chain(step.condition or "", ctx, direct=False)
        decided = own if own and through_agent(own) else job_chain
        if decided:
            line = step.condition_line or step.line
            condition = step.condition or job.condition or ""
            found.append(AgentUse(job, step, decided, line, f"if: {condition}".strip(), "decision"))
    return found


def github_propagation(pipeline: Pipeline) -> tuple[list[IndirectHit], list[CallTaint]]:
    """The shell sinks and calls of :func:`propagate`."""
    result = propagate(pipeline)
    return result.hits, result.calls


def propagate(pipeline: Pipeline) -> Propagation:
    """Follow untrusted data through intermediate values to shell sinks.

    Tracks, in step order within each job and in `needs` order across jobs:
    step outputs written via $GITHUB_OUTPUT, environment written via
    $GITHUB_ENV, env: values, job outputs → needs.*.outputs, outputs of
    actions known to emit attacker-controlled text, and inputs a caller in the
    scanned tree feeds with untrusted data. A sink is a `${{ }}` reference to
    such a value inside a run script or github-script body. Direct untrusted
    references are left to the direct-sink rules and not double-reported.
    An AI agent that takes in untrusted text passes it on in its outputs.
    """
    result = Propagation()
    hits, calls = result.hits, result.calls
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
        job_chain = _expr_chain(job.condition or "", ctx, direct=False)
        if job_chain and not through_agent(job_chain):
            job_chain = None

        files: dict[str, list[str]] = {}
        for step in job.steps:
            shell_vars = dict(ctx.env)
            for name, value in step.env.items():
                chain = _text_chain(str(value), ctx, {})
                if chain:
                    shell_vars[name] = chain

            agent = agent_of(step)
            if agent is None:
                files.update(_thread_files(step))
            else:
                intake = _agent_intake(pipeline, job, step, agent, ctx, shell_vars, files)
                if intake:
                    result.prompts.append(AgentPrompt(job, step, agent, *intake))
                    _taint_agent_outputs(step, agent, intake[0], ctx, shell_vars)
            result.uses.extend(_agent_uses(job, step, ctx, shell_vars, job_chain))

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
                            if "*" in n:
                                prev = ctx.step_glob.get(step.id, (origin, ()))[1]
                                ctx.step_glob[step.id] = (origin, (*prev, n))
                            else:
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
    return result

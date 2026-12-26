"""GitHub Actions parser: workflows and composite actions → normalized Pipeline.

Handles ``.github/workflows/*.y*ml`` workflows (plus the GitHub-compatible
Forgejo / Gitea Actions dialects under ``.forgejo/workflows`` and
``.gitea/workflows``) and ``action.y*ml`` composite actions.

Resolves triggers (with untrusted-input/privileged classification), top-level
and job permissions, steps with ``id``/``if``/``uses``/``run``/``env``/``with``,
job ``needs``/``outputs``, matrix flags, container/service images and
reusable-workflow job calls. Per-job reachability honours the job's ``if:``:
an event filter (``github.event_name == 'push'``) removes untrusted events, and
a recognized guard (fork check, maintainer gate) is recorded so rules can
lower confidence instead of escalating.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

from pipeward.core.models import (
    ImageRef,
    Job,
    Pipeline,
    Step,
    Trigger,
    UsesRef,
)
from pipeward.platforms.base import (
    ParseError,
    Platform,
    as_str_dict,
    item_line,
    key_line,
    load_yaml,
    value_line,
)

WORKFLOW_PATH_RE = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$")
FORGEJO_PATH_RE = re.compile(r"(^|/)\.forgejo/workflows/[^/]+\.ya?ml$")
GITEA_PATH_RE = re.compile(r"(^|/)\.gitea/workflows/[^/]+\.ya?ml$")

# Events where attacker-controllable input reaches a workflow that runs with
# secrets and (by default) a write-capable token.
PRIVILEGED_UNTRUSTED_EVENTS = {
    "pull_request_target",
    "workflow_run",
    "issue_comment",
    "issues",
    "discussion",
    "discussion_comment",
}
# Events carrying attacker input but running *without* secrets, and with a
# read-only token, when the pull request comes from a fork. GitHub applies the
# fork restrictions to the review events too, not only to pull_request.
INPUT_ONLY_UNTRUSTED_EVENTS = {
    "pull_request",
    "pull_request_review",
    "pull_request_review_comment",
}

GITHUB_HOSTED_RUNNER_RE = re.compile(r"^(ubuntu|windows|macos)-", re.IGNORECASE)

# `with: ref:` values / run text that select attacker-controlled PR code.
PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref"
    # the test merge of the proposed change into the base branch
    r"|github\.event\.pull_request\.merge_commit_sha"
    r"|github\.event\.workflow_run\.head_(branch|sha)"
    r"|refs/pull/"
    r"|github\.event\.issue\.number"
    r"|github\.event\.pull_request\.number",
)
# checkout `repository:` pointing at the fork.
PR_HEAD_REPO_RE = re.compile(
    r"github\.event\.pull_request\.head\.repo\.full_name"
    r"|github\.event\.workflow_run\.head_repository\.full_name"
)
# Manual checkouts that bypass actions/checkout (and its fork protections).
MANUAL_PR_CHECKOUT_RE = re.compile(
    r"\bgh\s+pr\s+checkout\b"
    r"|\bgh\s+repo\s+clone\b[^\n]*(head|pr|fork)"
    r"|\bgit\s+(fetch|pull)\b[^\n]*refs/pull/"
    r"|\bgit\s+clone\b[^\n]*(head\.repo|head_repository|PR_REPO|HEAD_REPO)",
    re.IGNORECASE,
)

GUARD_FORK_RE = re.compile(
    r"github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository"
    r"|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name"
    r"|github\.event\.workflow_run\.head_repository\.full_name\s*==\s*github\.repository"
    r"|github\.repository\s*==\s*github\.event\.workflow_run\.head_repository\.full_name"
    r"|github\.event\.pull_request\.head\.repo\.fork\s*==\s*false"
    r"|!\s*github\.event\.pull_request\.head\.repo\.fork\b"
    r"|github\.event\.workflow_run\.head_repository\.fork\s*==\s*false"
    r"|!\s*github\.event\.workflow_run\.head_repository\.fork\b",
)
GUARD_ASSOCIATION_RE = re.compile(
    r"author_association[^&|]*?(OWNER|MEMBER|COLLABORATOR)|"
    r"(OWNER|MEMBER|COLLABORATOR)[^&|]*?author_association"
)
GUARD_ACTOR_RE = re.compile(
    r"github\.(actor|triggering_actor|event\.sender\.login|event\.comment\.user\.login)"
    r"\s*==\s*'([^']+)'"
)
EVENT_EQ_RE = re.compile(r"github\.event_name\s*==\s*'([A-Za-z_]+)'")
EVENT_NE_RE = re.compile(r"github\.event_name\s*!=\s*'([A-Za-z_]+)'")


class GitHubActionsPlatform(Platform):
    name = "github"
    flavor = "github"

    def matches(self, rel_path: str) -> bool:
        if WORKFLOW_PATH_RE.search(rel_path):
            return True
        return posixpath.basename(rel_path) in ("action.yml", "action.yaml")

    def parse(self, text: str, rel_path: str) -> Pipeline:
        data = load_yaml(text, rel_path)
        if not isinstance(data, dict):
            raise ParseError(f"{rel_path}: workflow root is not a mapping")
        lines = text.splitlines()
        if posixpath.basename(rel_path) in ("action.yml", "action.yaml") and not (
            WORKFLOW_PATH_RE.search(rel_path)
            or FORGEJO_PATH_RE.search(rel_path)
            or GITEA_PATH_RE.search(rel_path)
        ):
            return self._parse_action(data, rel_path, lines)
        return self._parse_workflow(data, rel_path, lines)

    # -- workflows ----------------------------------------------------------------

    def _parse_workflow(self, data: dict, rel_path: str, lines: list[str]) -> Pipeline:
        pipeline = Pipeline(
            platform="github",
            file_path=rel_path,
            name=str(data.get("name") or ""),
            flavor=self.flavor,
            capabilities=frozenset({"permissions", "actions", "expressions"}),
        )

        pipeline.triggers = self._parse_triggers(data, pipeline)
        # 'on' may parse as boolean True under YAML 1.1-style loaders; handled
        # in _parse_triggers. Permissions and env are plain values.
        pipeline.permissions = data.get("permissions")
        if "permissions" in data:
            pipeline.permissions_line = key_line(data, "permissions")
        pipeline.env = as_str_dict(data.get("env"))
        if "env" in data:
            pipeline.env_line = key_line(data, "env")
        for t in pipeline.triggers:
            if t.event == "workflow_call":
                pipeline.flavor = (
                    "reusable-workflow" if self.flavor == "github" else pipeline.flavor
                )
                inputs = t.qualifiers.get("inputs")
                if isinstance(inputs, dict):
                    for name in inputs:
                        pipeline.inputs[str(name)] = key_line(inputs, name, t.line)

        jobs_node = data.get("jobs")
        if isinstance(jobs_node, dict):
            for job_key, job_node in jobs_node.items():
                if not isinstance(job_node, dict):
                    pipeline.warnings.append(f"job '{job_key}' is not a mapping; skipped")
                    continue
                job = self._parse_job(str(job_key), job_node, jobs_node, lines)
                job.cache_mode = job.cache_mode or str(data.get("cache-mode") or "").strip().lower()
                pipeline.jobs.append(job)
        resolve_reachability(pipeline)
        return pipeline

    def _parse_triggers(self, data: Any, pipeline: Pipeline) -> list[Trigger]:
        on_key = "on" if "on" in data else (True if True in data else None)
        if on_key is None:
            return []
        on = data[on_key]
        line = key_line(data, on_key)
        events: list[tuple[str, dict[str, Any], int]] = []
        if isinstance(on, str):
            events.append((on, {}, line))
        elif isinstance(on, list):
            for i, ev in enumerate(on):
                events.append((str(ev), {}, item_line(on, i, line)))
        elif isinstance(on, dict):
            for ev, quals in on.items():
                events.append((str(ev), as_str_dict(quals), key_line(on, ev, line)))
        else:
            pipeline.warnings.append("unrecognized 'on:' shape")
            return []

        raw_on = on if isinstance(on, dict) else {}
        triggers = []
        for event, quals, ev_line in events:
            if event == "workflow_run":
                upstreams = raw_on.get(event)
                names = upstreams.get("workflows") if isinstance(upstreams, dict) else None
                if isinstance(names, list):
                    quals = {**quals, "upstream_workflows": "\n".join(str(n) for n in names)}
                brs = upstreams.get("branches") if isinstance(upstreams, dict) else None
                if isinstance(brs, (list, str)):
                    br_list = brs if isinstance(brs, list) else [brs]
                    quals = {**quals, "branches": "\n".join(str(b) for b in br_list)}
            triggers.append(
                Trigger(
                    event=event,
                    line=ev_line,
                    qualifiers=quals,
                    untrusted_privileged=event in PRIVILEGED_UNTRUSTED_EVENTS,
                    untrusted_input=event in PRIVILEGED_UNTRUSTED_EVENTS
                    or event in INPUT_ONLY_UNTRUSTED_EVENTS,
                )
            )
        return triggers

    def _parse_job(self, name: str, node: dict, jobs_node: Any, lines: list[str]) -> Job:
        needs = node.get("needs")
        job = Job(
            name=name,
            line=key_line(jobs_node, name),
            key_path=f"jobs.{name}",
            permissions=node.get("permissions"),
            permissions_line=key_line(node, "permissions", 0) if "permissions" in node else 0,
            condition=str(node["if"]) if "if" in node else None,
            condition_line=value_line(node, "if", 0) if "if" in node else 0,
            env=as_str_dict(node.get("env")),
            matrix=isinstance(node.get("strategy"), dict) and "matrix" in node["strategy"],
            needs=[needs] if isinstance(needs, str) else [str(n) for n in needs or [] if n],
            outputs=as_str_dict(node.get("outputs")),
            cache_mode=str(node.get("cache-mode") or "").strip().lower(),
        )
        env_node = node.get("environment")
        if isinstance(env_node, dict):
            env_node = env_node.get("name")
        if env_node:
            job.environment = str(env_node)

        runs_on = node.get("runs-on")
        if isinstance(runs_on, str):
            job.runs_on = [runs_on]
        elif isinstance(runs_on, list):
            job.runs_on = [str(r) for r in runs_on]
        elif isinstance(runs_on, dict):
            labels = runs_on.get("labels")
            group = runs_on.get("group")
            if isinstance(labels, str):
                job.runs_on = [labels]
            elif isinstance(labels, list):
                job.runs_on = [str(r) for r in labels]
            if group:
                job.runs_on.append(f"group:{group}")

        container = node.get("container")
        if isinstance(container, str):
            job.images.append(ImageRef(container, value_line(node, "container"), "container"))
        elif isinstance(container, dict) and isinstance(container.get("image"), str):
            job.images.append(
                ImageRef(container["image"], value_line(container, "image"), "container")
            )
        services = node.get("services")
        if isinstance(services, dict):
            for svc in services.values():
                if isinstance(svc, dict) and isinstance(svc.get("image"), str):
                    job.images.append(ImageRef(svc["image"], value_line(svc, "image"), "service"))

        # Reusable-workflow call: normalize as a single pseudo-step so pinning
        # rules see the reference; the engine's link pass follows local calls.
        if isinstance(node.get("uses"), str):
            uses_line = value_line(node, "uses", job.line)
            job.steps.append(
                Step(
                    name=f"reusable workflow: {node['uses']}",
                    line=uses_line,
                    key_path=f"{job.key_path}.uses",
                    uses=_parse_uses(node["uses"], uses_line, lines),
                    with_=as_str_dict(node.get("with")),
                    secrets=node.get("secrets"),
                )
            )
            return job

        steps_node = node.get("steps")
        if isinstance(steps_node, list):
            for idx, step_node in enumerate(steps_node):
                if not isinstance(step_node, dict):
                    continue
                job.steps.append(self._parse_step(idx, step_node, steps_node, job.key_path, lines))
        return job

    def _parse_step(self, idx: int, node: dict, seq: Any, job_path: str, lines: list[str]) -> Step:
        line = item_line(seq, idx)
        uses = None
        if isinstance(node.get("uses"), str):
            uses = _parse_uses(node["uses"], value_line(node, "uses", line), lines)
        run = node.get("run")
        return Step(
            name=str(node.get("name") or (uses.raw if uses else f"step[{idx}]")),
            line=line,
            key_path=f"{job_path}.steps[{idx}]",
            index=idx,
            uses=uses,
            run=str(run) if run is not None else None,
            run_line=key_line(node, "run", line) if run is not None else 0,
            env=as_str_dict(node.get("env")),
            with_=as_str_dict(node.get("with")),
            shell=str(node["shell"]) if "shell" in node else None,
            working_directory=str(node.get("working-directory") or ""),
            id=str(node["id"]) if "id" in node else None,
            condition=str(node["if"]) if "if" in node else None,
            condition_line=value_line(node, "if", line) if "if" in node else 0,
        )

    # -- composite actions --------------------------------------------------------

    def _parse_action(self, data: dict, rel_path: str, lines: list[str]) -> Pipeline:
        pipeline = Pipeline(
            platform="github",
            file_path=rel_path,
            name=str(data.get("name") or ""),
            flavor="composite-action",
            capabilities=frozenset({"actions", "expressions"}),
        )
        inputs = data.get("inputs")
        if isinstance(inputs, dict):
            for name in inputs:
                pipeline.inputs[str(name)] = key_line(inputs, name)
        runs = data.get("runs")
        if not isinstance(runs, dict):
            pipeline.warnings.append("action metadata without a runs: mapping; nothing to analyze")
            return pipeline
        using = str(runs.get("using", ""))
        job = Job(name="composite", line=key_line(data, "runs"), key_path="runs")
        if using == "composite" and isinstance(runs.get("steps"), list):
            for idx, step_node in enumerate(runs["steps"]):
                if isinstance(step_node, dict):
                    job.steps.append(self._parse_step(idx, step_node, runs["steps"], "runs", lines))
        elif using == "docker" and isinstance(runs.get("image"), str):
            image = str(runs["image"])
            if image.startswith("docker://"):
                job.images.append(
                    ImageRef(image[len("docker://") :], value_line(runs, "image"), "image")
                )
        pipeline.jobs.append(job)
        return pipeline


class ForgejoActionsPlatform(GitHubActionsPlatform):
    """Forgejo Actions: GitHub-compatible workflow syntax under .forgejo/workflows."""

    name = "forgejo"
    flavor = "forgejo"

    def matches(self, rel_path: str) -> bool:
        return bool(FORGEJO_PATH_RE.search(rel_path))


class GiteaActionsPlatform(GitHubActionsPlatform):
    """Gitea Actions: GitHub-compatible workflow syntax under .gitea/workflows."""

    name = "gitea"
    flavor = "gitea"

    def matches(self, rel_path: str) -> bool:
        return bool(GITEA_PATH_RE.search(rel_path))


# -- reachability -------------------------------------------------------------------


def _strip_expr(cond: str) -> str:
    c = cond.strip()
    if c.startswith("${{") and c.endswith("}}"):
        c = c[3:-2]
    return c.strip()


def split_top_level(expr: str, op: str) -> list[str]:
    """Split an Actions expression on a binary operator at paren depth 0."""
    parts: list[str] = []
    buf: list[str] = []
    depth, i = 0, 0
    in_str = False
    while i < len(expr):
        ch = expr[i]
        if ch == "'":
            in_str = not in_str
        if not in_str:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif depth == 0 and expr.startswith(op, i):
                parts.append("".join(buf).strip())
                buf = []
                i += len(op)
                continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf).strip())
    return [p for p in parts if p]


def is_unsound_condition(cond: str | None) -> bool:
    """An `if:` that is always true because it is not a single expression.

    A block scalar (``if: |``) keeps a trailing newline, and text outside a
    ``${{ }}`` wrapper (``${{ a }} && ${{ b }}``) makes the whole value a
    non-empty string — both evaluate truthy regardless of the expression.
    """
    if cond is None or "${{" not in cond:
        return False
    if cond != cond.strip():
        return True
    stripped = cond.strip()
    return not (
        stripped.startswith("${{") and stripped.endswith("}}") and stripped.count("${{") == 1
    )


def is_constant_false(cond: str | None) -> bool:
    """An `if:` that is a literal false (``if: false``, ``if: ${{ false }}``) or needs one
    (``if: false && ...``), so the job never runs and is unreachable."""
    if cond is None or is_unsound_condition(cond):
        return False
    expr = _strip_expr(cond).strip()
    if expr.lower() == "'false'":
        return True
    return any(_unwrap(c).lower() in ("false", "0") for c in split_top_level(expr, "&&"))


def condition_events(cond: str | None, all_events: set[str]) -> set[str] | None:
    """Events a job can run on given its `if:` (None = unrestricted)."""
    if not cond or is_unsound_condition(cond):
        return None
    expr = _strip_expr(cond)
    allowed: set[str] | None = None
    for conjunct in split_top_level(expr, "&&"):
        c = conjunct.strip()
        while c.startswith("(") and c.endswith(")"):
            c = c[1:-1].strip()
        disjuncts = split_top_level(c, "||")
        eqs = [EVENT_EQ_RE.fullmatch(d.strip().strip("()").strip()) for d in disjuncts]
        if disjuncts and all(eqs):
            evs = {m.group(1) for m in eqs if m}
            allowed = evs if allowed is None else allowed & evs
            continue
        ne = EVENT_NE_RE.fullmatch(c)
        if ne:
            base = allowed if allowed is not None else set(all_events)
            allowed = base - {ne.group(1)}
    return allowed


def condition_guard(
    cond: str | None,
    all_events: set[str] | None = None,
    privileged: set[str] | None = None,
) -> str:
    """A recognized mitigating guard in a job condition ('' if none).

    Only guards that hold for the whole condition count: each must sit in a
    top-level ``&&`` conjunct, never inside an ``||`` that could bypass it.
    """
    if not cond or is_unsound_condition(cond):
        return ""
    expr = _strip_expr(cond)
    for conjunct in split_top_level(expr, "&&"):
        disjuncts = split_top_level(_unwrap(conjunct), "||")
        if len(disjuncts) > 1:
            # `a || b` guards only if every branch is guarded or can run only
            # on an event no outsider controls (e.g. merge_group, push).
            branch_guards = [_branch_guard(d, all_events, privileged) for d in disjuncts]
            if all(branch_guards):
                named = [g for g in branch_guards if g != _TRUSTED_EVENT_BRANCH]
                if named:
                    return named[0]
            continue
        found = _single_guard(conjunct)
        if found:
            return found
    return ""


_TRUSTED_EVENT_BRANCH = "trusted-event branch"
_OUTSIDER_EVENTS = PRIVILEGED_UNTRUSTED_EVENTS | INPUT_ONLY_UNTRUSTED_EVENTS


def _unwrap(text: str) -> str:
    """Strip parentheses that enclose the whole text."""
    c = text.strip()
    while c.startswith("(") and c.endswith(")"):
        depth = 0
        for i, ch in enumerate(c):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and i < len(c) - 1:
                return c  # the first "(" closes early: "(a) || (b)"
        c = c[1:-1].strip()
    return c


GUARD_UPSTREAM_TRUSTED_RE = re.compile(
    r"github\.event\.workflow_run\.event\s*==\s*"
    r"'(push|schedule|workflow_dispatch|release|merge_group)'"
)
GUARD_LABEL_RE = re.compile(
    r"github\.event\.label\.name\s*==|labels\.\*\.name|github\.event\.label\.name\s*!="
)


def _single_guard(text: str) -> str:
    if GUARD_FORK_RE.search(text):
        return "same-repository (non-fork) check"
    m = GUARD_UPSTREAM_TRUSTED_RE.search(text)
    if m:
        return f"upstream-run check (workflow_run.event == '{m.group(1)}')"
    if GUARD_ASSOCIATION_RE.search(text):
        return "author_association maintainer gate"
    m = GUARD_ACTOR_RE.search(text)
    if m and not m.group(2).endswith("[bot]"):
        return f"actor gate ({m.group(2)})"
    return ""


def _branch_guard(
    branch: str, all_events: set[str] | None = None, privileged: set[str] | None = None
) -> str:
    """The guard protecting one `||` branch, `_TRUSTED_EVENT_BRANCH` when the
    branch can only run on events outsiders cannot trigger, else ''."""
    inner = _unwrap(branch)
    if all_events is not None and privileged is not None:
        evs = condition_events(inner, all_events)
        if evs is not None and not (evs & privileged):
            return _TRUSTED_EVENT_BRANCH
    for part in split_top_level(inner, "&&"):
        p = _unwrap(part)
        m = EVENT_EQ_RE.fullmatch(p)
        if m and m.group(1) not in _OUTSIDER_EVENTS:
            return _TRUSTED_EVENT_BRANCH
    # A branch holds no top-level `||`, so this recursion always shrinks.
    return condition_guard(inner, all_events, privileged)


# `needs.<job>.outputs.<name> == 'true'` where the name says a script decided
# the actor or commit is trusted (a computed trust check).
TRUST_OUTPUT_RE = re.compile(
    r"needs\.[\w-]+\.outputs\.[\w-]*(?:trust|maintainer|allowed|authori[sz]ed|permission"
    r"|approved|is[-_]?member|collaborator|privileged)[\w-]*\s*==\s*(?:'true'|true)",
    re.IGNORECASE,
)


def _gate_kind(text: str) -> str:
    if GUARD_LABEL_RE.search(text):
        return "label"
    if TRUST_OUTPUT_RE.search(text):
        return "trust"
    return ""


def condition_approval_gate(
    cond: str | None,
    all_events: set[str] | None = None,
    privileged: set[str] | None = None,
) -> str:
    """'label' or 'trust' when the job only runs behind a human/computed
    approval in some top-level ``&&`` conjunct ('' otherwise). Each ``||``
    branch must carry the gate or be unable to run on an outsider event."""
    if not cond or is_unsound_condition(cond):
        return ""
    for conjunct in split_top_level(_strip_expr(cond), "&&"):
        disjuncts = split_top_level(_unwrap(conjunct), "||")
        kinds = []
        for d in disjuncts:
            kind = _gate_kind(d)
            if not kind and all_events is not None and privileged is not None:
                evs = condition_events(_unwrap(d), all_events)
                if evs is not None and not (evs & privileged):
                    kind = "trusted-event"
            kinds.append(kind)
        if disjuncts and all(kinds):
            real = [k for k in kinds if k != "trusted-event"]
            if real:
                return real[0]
    return ""


def condition_label_gate(cond: str | None) -> bool:
    """Back-compat helper: is there a label approval gate?"""
    return condition_approval_gate(cond) == "label"


_REQUIRED_OUTPUT_RE = re.compile(
    r"needs\.([\w-]+)\.outputs\.[\w-]+\s*(?:!=\s*''|!=\s*\"\"|==\s*'[^']+'|==\s*true)"
)


def required_output_deps(cond: str | None) -> set[str]:
    """Dependencies whose outputs a top-level conjunct requires to be set: the
    job cannot run unless those dependencies ran, even under always()."""
    if not cond or is_unsound_condition(cond):
        return set()
    deps: set[str] = set()
    for conjunct in split_top_level(_strip_expr(cond), "&&"):
        disjuncts = split_top_level(_unwrap(conjunct), "||")
        found = [set(_REQUIRED_OUTPUT_RE.findall(d)) for d in disjuncts]
        if found and all(found):
            deps |= set.intersection(*found)
    return deps


# A step that asks GitHub which rights somebody has on the repository.
_ACCESS_CHECK_RE = re.compile(
    r"getCollaboratorPermissionLevel|\bcollaborators/[^\s\"']+/permission\b"
)
_OUTPUT_RE = re.compile(r"needs\.([\w-]+)\.outputs\.([\w-]+)")
_STEP_OUTPUT_RE = re.compile(r"steps\.([\w-]+)\.outputs\.")


def _asks_for_access(step: Step) -> bool:
    text = f"{step.run or ''}\n{step.with_.get('script') or ''}"
    code = (line for line in text.splitlines() if not line.lstrip().startswith(("#", "//")))
    return bool(_ACCESS_CHECK_RE.search("\n".join(code)))


def access_check_guard(job: Job, by_name: dict[str, Job]) -> str:
    """A guard for `if: needs.gate.outputs.allowed == 'true'` when the step that sets
    `allowed` asks GitHub for the user's rights.

    The name has to say that `true` means trusted: the same question is often asked to
    let maintainers *skip* a rule that outsiders must follow (`is_external == 'true'`).
    The script is not evaluated, so findings stay, with the caution every guard gets.
    """
    if not job.condition or is_unsound_condition(job.condition):
        return ""
    for conjunct in split_top_level(_strip_expr(job.condition), "&&"):
        text = _unwrap(conjunct).strip()
        if not TRUST_OUTPUT_RE.fullmatch(text):
            continue
        found = _OUTPUT_RE.match(text)
        gate = by_name.get(found[1]) if found and found[1] in job.needs else None
        if found is None or gate is None:
            continue
        sources = set(_STEP_OUTPUT_RE.findall(str(gate.outputs.get(found[2], ""))))
        if any(step.id in sources and _asks_for_access(step) for step in gate.steps):
            return f"permission check in job '{gate.name}'"
    return ""


def resolve_reachability(pipeline: Pipeline) -> None:
    """Per-job untrusted reachability from triggers, job `if:` filters and guards.

    `needs:` dependencies propagate a guard or event filter to dependent jobs
    (a skipped dependency skips its dependents) unless the dependent's own
    condition uses always()/failure()/cancelled().
    """
    all_events = pipeline.trigger_events()
    privileged = {t.event for t in pipeline.triggers if t.untrusted_privileged}
    by_name = {j.name: j for j in pipeline.jobs}
    resolved: dict[str, tuple[set[str] | None, str]] = {}

    def resolve(job: Job, seen: frozenset[str]) -> tuple[set[str] | None, str]:
        if job.name in resolved:
            return resolved[job.name]
        events = condition_events(job.condition, all_events)
        guard = condition_guard(job.condition, all_events, privileged)
        guard = guard or access_check_guard(job, by_name)
        status_override = bool(
            job.condition and re.search(r"\b(always|failure|cancelled)\s*\(", job.condition)
        )
        deps = (
            list(job.needs)
            if not status_override
            else sorted(required_output_deps(job.condition) & set(job.needs))
        )
        for dep in deps:
            dep_job = by_name.get(dep)
            if dep_job is None or dep in seen:
                continue
            dep_events, dep_guard = resolve(dep_job, seen | {job.name})
            if dep_events is not None:
                events = dep_events if events is None else events & dep_events
            guard = guard or dep_guard
        resolved[job.name] = (events, guard)
        return resolved[job.name]

    for job in pipeline.jobs:
        # Reset: resolve_reachability may run again (cross-workflow linking,
        # workflow_run demotion), and must be able to clear an earlier verdict.
        job.reachable_from_untrusted = False
        job.untrusted_reason = ""
        job.guard = ""
        job.approval_gate = ""
        events, guard = resolve(job, frozenset())
        if is_constant_false(job.condition):
            events = set()
        effective = all_events if events is None else (events & all_events) or set()
        job.events = frozenset(effective) if events is not None else None
        reachable_events = sorted(effective & privileged)
        job.guard = guard if reachable_events else ""
        if reachable_events and not guard:
            gate = condition_approval_gate(job.condition, all_events, privileged)
            inherited = [
                t.qualifiers.get("approval_gate")
                for t in pipeline.triggers
                if t.event in reachable_events and t.untrusted_privileged
            ]
            if gate == "label":
                job.approval_gate = (
                    "label gate (runs only after a maintainer adds a label; new "
                    "commits pushed after labeling still run unless the SHA is pinned)"
                )
            elif gate == "trust":
                job.approval_gate = (
                    "computed trust check (a job output decides whether the actor or "
                    "commit is trusted; verify the script that sets it)"
                )
            elif inherited and all(inherited):
                job.approval_gate = str(inherited[0])
            elif job.environment:
                job.approval_gate = (
                    f"deployment environment '{job.environment}' (a gate only if it "
                    "requires reviewers)"
                )
        if reachable_events and not guard:
            job.reachable_from_untrusted = True
            job.untrusted_reason = (
                f"workflow triggered by {', '.join(reachable_events)}: "
                "attacker-controllable input reaches jobs that run with secrets access"
            )
        elif reachable_events:
            job.untrusted_reason = (
                f"triggered by {', '.join(reachable_events)} but guarded by a {guard}"
            )
    # A job that needs an approval-gated job runs only after that approval
    # (unless its own `if:` overrides the dependency status).
    changed = True
    while changed:
        changed = False
        for job in pipeline.jobs:
            if job.approval_gate or job.guard or not job.reachable_from_untrusted:
                continue
            deps = job.needs
            if job.condition and re.search(r"\b(always|failure|cancelled)\s*\(", job.condition):
                deps = sorted(required_output_deps(job.condition) & set(job.needs))
            gated = next(
                (
                    by_name[d].approval_gate
                    for d in deps
                    if d in by_name and by_name[d].approval_gate
                ),
                "",
            )
            if gated:
                job.approval_gate = gated
                changed = True


def job_events(pipeline: Pipeline, job: Job) -> set[str]:
    """The trigger events a job can actually run on."""
    events = pipeline.trigger_events()
    return set(job.events) & events if job.events is not None else events


# -- step classification helpers ---------------------------------------------------


def _parse_uses(raw: str, line: int, lines: list[str] | None = None) -> UsesRef:
    raw = raw.strip()
    comment = ""
    if lines and 0 < line <= len(lines):
        text = lines[line - 1]
        if "#" in text:
            comment = text.split("#", 1)[1].strip()
    if raw.startswith("docker://"):
        ref = raw[len("docker://") :]
        name, _, version = ref.partition("@")
        return UsesRef(
            raw=raw, name=f"docker://{name}", version=version or None, line=line, comment=comment
        )
    name, _, version = raw.partition("@")
    if not name.startswith((".", "/", "$/")):
        # owner/repo references are case-insensitive on GitHub; normalize so
        # `Actions/Checkout` is recognized like `actions/checkout`.
        name = name.lower()
    return UsesRef(raw=raw, name=name, version=version or None, line=line, comment=comment)


def is_checkout(step: Step) -> bool:
    return bool(step.uses and step.uses.name.rstrip("/").endswith("actions/checkout"))


# Which events carry the payload a PR-head reference reads. A reference to a
# payload the triggering event does not have expands to an empty string, so
# actions/checkout falls back to the default branch (trusted code): e.g.
# `ref: ${{ github.event.pull_request.head.sha }}` under issue_comment.
_PR_PAYLOAD_EVENTS = {
    "pull_request_target",
    "pull_request",
    "pull_request_review",
    "pull_request_review_comment",
}
_PAYLOAD_EVENTS: tuple[tuple[re.Pattern[str], frozenset[str]], ...] = (
    (re.compile(r"github\.event\.pull_request\.|github\.head_ref"), frozenset(_PR_PAYLOAD_EVENTS)),
    (re.compile(r"github\.event\.workflow_run\."), frozenset({"workflow_run"})),
    (re.compile(r"github\.event\.issue\."), frozenset({"issue_comment", "issues"})),
)


def _payload_available(text: str, regex: re.Pattern[str], events: set[str] | None) -> bool:
    """Does `regex` match a reference that at least one of `events` populates?"""
    for m in regex.finditer(text):
        if events is None or m.group(0).startswith("refs/pull/"):
            return True
        family = next((evs for rx, evs in _PAYLOAD_EVENTS if rx.match(m.group(0))), None)
        if family is None or family & events:
            return True
    return False


def is_pr_head_checkout(step: Step, events: set[str] | None = None, job: Job | None = None) -> bool:
    """Does this step check out attacker-controlled PR-head code?

    Matches actions/checkout with a PR-head ref or fork repository, or raw
    git/gh commands fetching PR head refs inside run scripts. With `events`
    (the privileged events that reach the job), a checkout `ref:`/`repository:`
    that only reads a payload none of those events carries is not a PR-head
    checkout: it expands to empty and checks out the default branch.
    """
    if is_checkout(step):
        ref = str(step.with_.get("ref", ""))
        if _payload_available(ref, PR_HEAD_REF_RE, events):
            return True
        repo = str(step.with_.get("repository", ""))
        if _payload_available(repo, PR_HEAD_REPO_RE, events):
            return True
    if step.run:
        # The PR-head reference must be an argument of a command that brings
        # PR code into the workspace. `git show/log/diff <head_sha>` only reads
        # history, and an unrelated `git fetch` elsewhere in the script is not
        # a checkout of that ref.
        # `git fetch` alone only adds git objects; PR files reach the working
        # tree only if the script also checks them out (or merges, resets...).
        scripts = [s.run for s in (job.steps if job else [step]) if s.run]
        fetch_only = not any(_WORKTREE_RE.search(text) for text in scripts)
        for command in _COMMAND_SPLIT_RE.split(_expand_env(step, job)):
            if PR_HEAD_REF_RE.search(command) and _CODE_FETCH_RE.search(command):
                if fetch_only and _GIT_FETCH_RE.search(command):
                    continue
                return True
        if is_fork_archive_download(step, job):
            return True
        m = MANUAL_PR_CHECKOUT_RE.search(step.run)
        if m and not (fetch_only and _GIT_FETCH_RE.search(m.group(0))):
            return True
    return False


_GIT_FETCH_RE = re.compile(r"\bgit\s+(?:-C\s+\S+\s+)?fetch\b")
_WORKTREE_RE = re.compile(
    r"\bgit\s+(?:-C\s+\S+\s+)?(checkout|switch|pull|clone|reset|merge|rebase|"
    r"cherry-pick|restore|am|apply|worktree\s+add|read-tree|stash\s+apply)(?![\w-])"
    r"|\bgh\s+(pr|repo)\s+(checkout|clone)\b"
)


# Fork code also arrives as an archive or a raw file, without any git command.
_DOWNLOAD_RE = re.compile(r"\b(?:curl|wget)\b|\bgh\s+api\b")
_ARCHIVE_URL_RE = re.compile(
    r"/(?:archive|tarball|zipball|raw)/|\bcodeload\.github\.com/|\braw\.githubusercontent\.com/"
)
_UNPACK_RE = re.compile(r"\b(?:tar|bsdtar|unzip|7z|sh|bash|python3?|node)\b", re.IGNORECASE)
_SHELL_VAR_RE = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")


def _expand_env(step: Step, job: Job | None) -> str:
    """The script with each ``$NAME`` that ``env:`` sets replaced by its value."""
    env = {**(job.env if job else {}), **step.env}
    text = (step.run or "").replace("\\\n", " ")
    return _SHELL_VAR_RE.sub(lambda m: str(env.get(m.group(1) or m.group(2), m.group(0))), text)


def is_fork_archive_download(step: Step, job: Job | None = None) -> bool:
    """Does the script download PR-head code with curl, wget or ``gh api``, in a
    job that unpacks or runs what it downloaded?"""
    if not step.run:
        return False
    scripts = [s.run for s in (job.steps if job else [step]) if s.run]
    if not any(_UNPACK_RE.search(text) for text in scripts):
        return False
    return any(
        _DOWNLOAD_RE.search(command)
        and _ARCHIVE_URL_RE.search(command)
        and (PR_HEAD_REF_RE.search(command) or PR_HEAD_REPO_RE.search(command))
        for command in _COMMAND_SPLIT_RE.split(_expand_env(step, job))
    )


_COMMAND_SPLIT_RE = re.compile(r"\n|&&|\|\||;")
_CODE_FETCH_RE = re.compile(
    r"\bgit\s+(?:-C\s+\S+\s+)?(checkout|switch|fetch|pull|clone|reset|merge|rebase|"
    r"cherry-pick|worktree\s+add)\b|\bgh\s+pr\s+checkout\b"
)


def checkout_ref_from_step_output(step: Step) -> bool:
    """actions/checkout whose ref comes from an earlier step's output — the
    usual shape of comment-triggered PR checkouts (a helper action resolves
    the PR head and the checkout consumes it)."""
    if not is_checkout(step):
        return False
    ref = str(step.with_.get("ref", ""))
    return bool(re.search(r"\$\{\{[^}]*\b(steps|needs)\.[^}]*\}\}", ref))


def is_manual_checkout(step: Step) -> bool:
    return bool(step.run and MANUAL_PR_CHECKOUT_RE.search(step.run)) or is_fork_archive_download(
        step
    )


def allows_unsafe_checkout(step: Step) -> bool:
    if not is_checkout(step):
        return False
    value = step.with_.get("allow-unsafe-pr-checkout")
    return value is True or str(value).strip().lower() == "true"


# actions/checkout releases that carry GitHub's 2026 fork-checkout protection
# (v7.0.0, backported to these minors). Older pins run without it.
CHECKOUT_PROTECTED_MINIMUM = {2: (2, 8, 0), 3: (3, 7, 0), 4: (4, 4, 0), 5: (5, 1, 0), 6: (6, 1, 0)}
_VERSION_RE = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def checkout_protection(step: Step) -> str:
    """'protected' | 'unprotected' | 'unknown' for an actions/checkout step."""
    if not is_checkout(step) or step.uses is None:
        return "unknown"
    ref = step.uses.version or ""
    candidate = ref
    if step.uses.is_sha_pinned:
        m = _VERSION_RE.search(step.uses.comment or "")
        if not m:
            return "unknown"
        candidate = m.group(0)
    m = _VERSION_RE.fullmatch(candidate.strip())
    if not m:
        return "unknown"  # a branch name such as main
    major = int(m.group(1))
    if major >= 7:
        return "protected"
    if major <= 1:
        return "unprotected"
    if m.group(2) is None and not step.uses.is_sha_pinned:
        return "protected"  # moving major tag (@v4) follows the backport
    version = (major, int(m.group(2) or 0), int(m.group(3) or 0))
    return "protected" if version >= CHECKOUT_PROTECTED_MINIMUM[major] else "unprotected"


ARTIFACT_DOWNLOAD_ACTIONS = {
    "actions/download-artifact",
    "dawidd6/action-download-artifact",
}
ARTIFACT_UPLOAD_ACTIONS = {"actions/upload-artifact"}


def is_artifact_download(step: Step) -> bool:
    """Does this step pull artifacts produced by another (possibly untrusted) run?

    ``actions/download-artifact`` without ``run-id`` only fetches artifacts of
    the *current* run (produced by this workflow's own earlier jobs), which the
    triggering run cannot influence, so it is not counted. Third-party
    downloaders default to another workflow's run; ``gh run download`` and
    github-script artifact APIs fetch from arbitrary runs.
    """
    if step.uses and step.uses.name in ARTIFACT_DOWNLOAD_ACTIONS:
        if step.uses.name == "actions/download-artifact":
            return bool(step.with_.get("run-id") or step.with_.get("run_id"))
        return True
    if step.uses and step.uses.name == "actions/github-script":
        script = str(step.with_.get("script", ""))
        return bool(re.search(r"\b(downloadArtifact|listWorkflowRunArtifacts)\b", script))
    return bool(step.run and re.search(r"\bgh\s+run\s+download\b", step.run))


_OUTSIDE_WORKSPACE_RE = re.compile(
    r"^\s*(\$\{\{\s*(runner\.temp|env\.RUNNER_TEMP)\s*\}\}|\$\{?RUNNER_TEMP\}?|/tmp\b|/var/tmp\b)"
)


def artifact_outside_workspace(step: Step) -> bool:
    """Is the artifact extracted outside the workspace (runner.temp, /tmp)?

    Then it cannot replace the scripts and local actions that later steps run
    from the checkout; its contents are still untrusted *data*.
    """
    if step.uses and step.uses.name in ARTIFACT_DOWNLOAD_ACTIONS:
        return bool(_OUTSIDE_WORKSPACE_RE.match(str(step.with_.get("path", ""))))
    if step.run:
        m = re.search(r"\bgh\s+run\s+download\b[^\n]*?(?:-D|--dir)[\s=]+[\"']?(\S+)", step.run)
        return bool(m and _OUTSIDE_WORKSPACE_RE.match(m.group(1)))
    return False


def is_artifact_upload(step: Step) -> bool:
    return bool(step.uses and step.uses.name in ARTIFACT_UPLOAD_ACTIONS)


def persists_credentials(step: Step) -> bool:
    """actions/checkout persists the repo token into .git config unless
    persist-credentials is explicitly false."""
    if not is_checkout(step):
        return False
    value = step.with_.get("persist-credentials")
    return not (value is False or str(value).strip().lower() == "false")


CACHE_ACTIONS = {"actions/cache", "actions/cache/restore", "actions/cache/save"}
CACHE_SETUP_ACTIONS = {
    "actions/setup-node",
    "actions/setup-python",
    "actions/setup-go",
    "actions/setup-java",
    "actions/setup-dotnet",
    "astral-sh/setup-uv",
    "pnpm/action-setup",
}


def uses_cache(step: Step) -> bool:
    """Does this step restore (and possibly write) a GitHub Actions cache?"""
    if step.uses is None:
        return False
    if step.uses.name in CACHE_ACTIONS:
        return True
    if step.uses.name in CACHE_SETUP_ACTIONS:
        value = step.with_.get("cache", step.with_.get("enable-cache"))
        if value is None:
            # setup-go caches by default since v4; the others need an opt-in.
            return step.uses.name == "actions/setup-go"
        return str(value).strip().lower() not in ("", "false", "none")
    return False


PUBLISH_RE = re.compile(
    r"\b(npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b"
    r"|\bgem\s+push\b|\bdocker\s+(push|buildx\s+build[^\n]*--push)\b|\bgoreleaser\b"
    r"|\bgh\s+release\s+(create|upload)\b|\bpoetry\s+publish\b|\buv\s+publish\b"
    r"|\bmvn\b[^\n]*\bdeploy\b|\bgradle\b[^\n]*\bpublish\b|\bdotnet\s+nuget\s+push\b"
)
PUBLISH_ACTIONS = {
    "pypa/gh-action-pypi-publish",
    "docker/build-push-action",
    "softprops/action-gh-release",
    "goreleaser/goreleaser-action",
    "js-devtools/npm-publish",
    "changesets/action",
}


def publishes(job: Job) -> bool:
    """Heuristic: does this job publish a release/package/image?"""
    for step in job.steps:
        if step.uses and step.uses.name in PUBLISH_ACTIONS:
            name = step.uses.name
            if name == "docker/build-push-action":
                # Builds only unless push: true (or an expression).
                if str(step.with_.get("push", "false")).strip().lower() == "false":
                    continue
            elif name == "changesets/action" and not step.with_.get("publish"):
                continue  # version PRs only; publishing needs a publish: command
            return True
        if step.run and PUBLISH_RE.search(step.run):
            return True
    return False


def is_self_hosted(job: Job) -> bool:
    """Best-effort: any runs-on label that is not a known GitHub-hosted image."""
    for label in job.runs_on:
        if "${{" in label:
            continue  # expression — can't resolve statically
        if label.lower() == "self-hosted":
            return True
        if label.startswith("group:"):
            continue  # larger-runner groups are usually GitHub-hosted
        if not GITHUB_HOSTED_RUNNER_RE.match(label.strip()):
            return True
    return False


def effective_permissions(pipeline: Pipeline, job: Job) -> Any:
    """The token permissions a job actually runs with (job overrides workflow)."""
    return job.permissions if job.permissions is not None else pipeline.permissions


def grants(perms: Any, scope: str) -> bool:
    """Does a permissions value grant write on `scope` (or everything)?"""
    if isinstance(perms, str):
        return perms.strip() == "write-all"
    if isinstance(perms, dict):
        return str(perms.get(scope, "")).strip() == "write"
    return False

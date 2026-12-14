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
    "pull_request_review",
    "pull_request_review_comment",
}
# Events carrying attacker input but running *without* secrets by default.
INPUT_ONLY_UNTRUSTED_EVENTS = {"pull_request"}

GITHUB_HOSTED_RUNNER_RE = re.compile(r"^(ubuntu|windows|macos)-", re.IGNORECASE)

# `with: ref:` values / run text that select attacker-controlled PR code.
PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref"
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
                pipeline.jobs.append(self._parse_job(str(job_key), job_node, jobs_node, lines))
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

        triggers = []
        for event, quals, ev_line in events:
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
        )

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


def condition_guard(cond: str | None) -> str:
    """A recognized mitigating guard in a job condition ('' if none).

    Only guards that hold for the whole condition count: each must sit in a
    top-level ``&&`` conjunct, never inside an ``||`` that could bypass it.
    """
    if not cond or is_unsound_condition(cond):
        return ""
    expr = _strip_expr(cond)
    for conjunct in split_top_level(expr, "&&"):
        if len(split_top_level(conjunct.strip("() "), "||")) > 1:
            continue
        if GUARD_FORK_RE.search(conjunct):
            return "same-repository (non-fork) check"
        if GUARD_ASSOCIATION_RE.search(conjunct):
            return "author_association maintainer gate"
        m = GUARD_ACTOR_RE.search(conjunct)
        if m and not m.group(2).endswith("[bot]"):
            return f"actor gate ({m.group(2)})"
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
        guard = condition_guard(job.condition)
        status_override = bool(
            job.condition and re.search(r"\b(always|failure|cancelled)\s*\(", job.condition)
        )
        if not status_override:
            for dep in job.needs:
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
        events, guard = resolve(job, frozenset())
        effective = all_events if events is None else (events & all_events) or set()
        job.events = frozenset(effective) if events is not None else None
        reachable_events = sorted(effective & privileged)
        job.guard = guard if reachable_events else ""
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
    if not name.startswith((".", "/")):
        # owner/repo references are case-insensitive on GitHub; normalize so
        # `Actions/Checkout` is recognized like `actions/checkout`.
        name = name.lower()
    return UsesRef(raw=raw, name=name, version=version or None, line=line, comment=comment)


def is_checkout(step: Step) -> bool:
    return bool(step.uses and step.uses.name.rstrip("/").endswith("actions/checkout"))


def is_pr_head_checkout(step: Step) -> bool:
    """Does this step check out attacker-controlled PR-head code?

    Matches actions/checkout with a PR-head ref or fork repository, or raw
    git/gh commands fetching PR head refs inside run scripts.
    """
    if is_checkout(step):
        ref = str(step.with_.get("ref", ""))
        if PR_HEAD_REF_RE.search(ref):
            return True
        if PR_HEAD_REPO_RE.search(str(step.with_.get("repository", ""))):
            return True
    if step.run:
        if PR_HEAD_REF_RE.search(step.run) and re.search(
            r"\bgit\s+(checkout|fetch|pull|clone)\b|\bgh\s+pr\s+checkout\b", step.run
        ):
            return True
        if MANUAL_PR_CHECKOUT_RE.search(step.run):
            return True
    return False


def checkout_ref_from_step_output(step: Step) -> bool:
    """actions/checkout whose ref comes from an earlier step's output — the
    usual shape of comment-triggered PR checkouts (a helper action resolves
    the PR head and the checkout consumes it)."""
    if not is_checkout(step):
        return False
    ref = str(step.with_.get("ref", ""))
    return bool(re.search(r"\$\{\{[^}]*\b(steps|needs)\.[^}]*\}\}", ref))


def is_manual_checkout(step: Step) -> bool:
    return bool(step.run and MANUAL_PR_CHECKOUT_RE.search(step.run))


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

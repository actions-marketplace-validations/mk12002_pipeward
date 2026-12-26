"""Attack paths: chain findings and pipeline structure into end-to-end routes.

A finding says "this line is wrong". An attack path says "an outsider opens
a PR → their branch name executes in this step → that step holds NPM_TOKEN
and id-token: write → they can publish your package". Paths are assembled
after risk assessment from:

* an **entry** — a trigger that admits attacker-controlled input;
* a **foothold** — a finding that gives the attacker code execution in a job
  (pwn-request checkout, any injection kind);
* the job's **capabilities** — secrets it references, write scopes of its
  token, OIDC, self-hosted runners, cache writes, publishing steps;
* for the **cross-workflow artifact chain**, the hop from an unprivileged
  ``pull_request`` workflow's uploaded artifact into a privileged
  ``workflow_run`` workflow that downloads it and then runs code.

A foothold with nothing valuable in reach is not reported as a path.
Paths never change the score (the findings already count); they explain
*why* the top findings matter and are emitted in every format — as SARIF
``codeFlows`` for code-scanning UIs.
"""

from __future__ import annotations

import posixpath
import re

from pipeward.core.models import (
    AttackPath,
    Confidence,
    Finding,
    Job,
    PathHop,
    Pipeline,
    Severity,
)
from pipeward.platforms.azure_pipelines import is_self_hosted_pool
from pipeward.platforms.github_actions import (
    artifact_outside_workspace,
    effective_permissions,
    is_artifact_download,
    is_artifact_upload,
    is_pr_head_checkout,
    is_self_hosted,
    job_events,
    publishes,
    uses_cache,
)
from pipeward.rules.common import SECRETISH_NAME_RE

FOOTHOLD_KINDS = {
    "pwn-request": "attacker-controlled PR code is checked out and executed",
    "expression-injection": "attacker text is executed as shell",
    "indirect-injection": "attacker text reaches a shell through an intermediate value",
    "script-injection": "attacker text is executed as JavaScript (github-script)",
    "env-injection": "attacker text rewrites the environment of later steps",
    "variable-injection": "MR-author text is expanded unquoted into a script",
    "groovy-interpolation": "change-request text is interpolated into a shell command",
    "agent-prompt-injection": "attacker text gives an AI agent instructions",
    "agent-output-injection": "attacker text comes back out of an AI agent and is executed",
    "macro-injection": "PR-author text is macro-expanded into a script",
}
# `secrets.NAME` as an expression reference, not inside a word or a file name
# (e.g. `redact_secrets.cjs`).
SECRET_REF_RE = re.compile(r"(?<![\w.-])secrets\.([A-Za-z_][A-Za-z0-9_]*)")
STRONG = {"secrets", "write-token", "oidc", "publish"}
# Platforms whose non-privileged PR builds from forks get neither secrets nor a
# write-capable token (GitHub `pull_request`, Azure PR validation): there an
# outsider's foothold only reaches the runner itself.
FORK_ISOLATED_PLATFORMS = {"github", "azure"}
FORK_REACHABLE_CAPS = {"runner"}
# Login action -> (kind of identity, the input that names it).
_CLOUD_LOGINS = {
    "aws-actions/configure-aws-credentials": ("AWS IAM role", "role-to-assume"),
    "google-github-actions/auth": ("GCP service account", "service_account"),
    "azure/login": ("Azure client ID", "client-id"),
}


def build(pipelines: list[Pipeline], findings: list[Finding]) -> list[AttackPath]:
    by_file = {p.file_path: p for p in pipelines}
    paths: list[AttackPath] = []

    grouped: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        if (
            f.kind in FOOTHOLD_KINDS
            and f.job_name
            and f.confidence >= Confidence.MEDIUM
            # An injection whose source is not actually attacker-controllable
            # (payload the event does not carry, a pinned workflow_run branch,
            # fork-empty pull_requests) must not seed a path, even LOW.
            and f.source_controllable
        ):
            grouped.setdefault((f.file_path, f.job_name), []).append(f)

    for (file_path, job_name), footholds in sorted(grouped.items()):
        pipeline = by_file.get(file_path)
        if pipeline is None:
            continue
        job = next((j for j in pipeline.jobs if j.name == job_name), None)
        if job is None:
            continue
        found = _entry(pipeline, job)
        if found is None:
            continue
        entry, privileged = found
        caps = _capabilities(pipeline, job)
        if not privileged and pipeline.platform in FORK_ISOLATED_PLATFORMS:
            caps = [c for c in caps if c[0] in FORK_REACHABLE_CAPS]
        limited = all(_limited_agent(f) for f in footholds)
        if limited:
            caps = [c for c in caps if c[0] == "write-token"]
        if not caps:
            continue
        paths.append(_job_path(pipeline, job, entry, footholds, caps, limited))

    paths.extend(_artifact_chains(pipelines))
    unique = {p.id: p for p in paths}
    return sorted(unique.values(), key=lambda p: p.sort_key())


def _limited_agent(f: Finding) -> bool:
    """An agent with a short tool list: it can misuse the token through its tools,
    but it has no shell with which to read secrets or take over the runner."""
    return f.kind == "agent-prompt-injection" and not f.escalatable


# -- pieces ---------------------------------------------------------------------------


def _entry(pipeline: Pipeline, job: Job) -> tuple[PathHop, bool] | None:
    """The untrusted trigger that reaches this job, if any, and whether it is
    privileged (runs with the base repository's secrets and token)."""
    events = job_events(pipeline, job) if pipeline.platform == "github" else None
    candidates = [
        t for t in pipeline.triggers if t.untrusted_input and (events is None or t.event in events)
    ]
    if not candidates:
        return None
    # Prefer privileged entries: they are what makes the capabilities reachable.
    candidates.sort(key=lambda t: (not t.untrusted_privileged, t.line, t.event))
    t = candidates[0]
    origin = t.qualifiers.get("inherited_from")
    if origin:
        hop = PathHop(
            "entry",
            f"'{t.event}' event on {origin}, which calls this file",
            str(origin),
            1,
        )
        return hop, t.untrusted_privileged
    what = {
        "merge_request_event": "a merge request (author controls branch, title, code)",
        "change-request": "a multibranch change request (author controls branch, title, code)",
        "pr": "a PR validation build (author controls branch, commit message, code)",
    }.get(t.event, f"the '{t.event}' event (attacker-controllable input)")
    return (
        PathHop("entry", f"An outsider triggers {what}", pipeline.file_path, t.line),
        t.untrusted_privileged,
    )


def _writable_cache(pipeline: Pipeline, job: Job) -> int:
    """Line of the job or cache step if an outsider's run may save a cache, else 0.

    Since June 2026 GitHub gives runs of low-trust events a read-only cache unless
    the workflow asks for write access. Code in such a job can then write any key,
    with or without a cache step. Forgejo and Gitea have no such restriction.
    """
    if pipeline.flavor in ("forgejo", "gitea"):
        return next((s.line for s in job.steps if uses_cache(s)), 0)
    return job.line if job.cache_mode in ("write", "write-only") else 0


def _capabilities(pipeline: Pipeline, job: Job) -> list[tuple[str, PathHop]]:
    caps: list[tuple[str, PathHop]] = []
    secret_names: set[str] = set()
    first_line = 0
    scopes = [pipeline.env, job.env]
    for step in job.steps:
        texts = [step.run or ""] + [str(v) for v in step.env.values()]
        texts += [str(v) for v in step.with_.values()]
        for text in texts:
            names = set(SECRET_REF_RE.findall(text)) - {"GITHUB_TOKEN"}
            if re.search(r"toJSON\(\s*secrets\s*\)|\bsecrets\s*\[", text, re.IGNORECASE):
                names.add("(every secret via the secrets context)")
            if names and not first_line:
                first_line = step.line
            secret_names |= names
    for scope in scopes:
        for key, value in scope.items():
            sval = str(value)
            names = set(SECRET_REF_RE.findall(sval)) - {"GITHUB_TOKEN"}
            if pipeline.platform != "github" and (
                SECRETISH_NAME_RE.search(key) or sval.startswith("credentials(")
            ):
                names.add(key)
            secret_names |= names
    if secret_names:
        caps.append(
            (
                "secrets",
                PathHop(
                    "capability",
                    f"Reads secrets: {', '.join(sorted(secret_names))}",
                    pipeline.file_path,
                    first_line or job.line,
                ),
            )
        )

    if pipeline.platform == "github":
        perms = effective_permissions(pipeline, job)
        line = job.permissions_line or pipeline.permissions_line or job.line
        # Composite actions and reusable workflows run with the *caller's*
        # token, so an absent block there says nothing about what it can do.
        callee = pipeline.flavor in ("composite-action", "reusable-workflow")
        if perms is None and job.reachable_from_untrusted and not callee:
            caps.append(
                (
                    "write-token",
                    PathHop(
                        "capability",
                        "GITHUB_TOKEN with the repository default permissions "
                        "(write on many repositories) — no permissions: block",
                        pipeline.file_path,
                        job.line,
                    ),
                )
            )
        elif isinstance(perms, str) and perms.strip() == "write-all":
            caps.append(
                (
                    "write-token",
                    PathHop("capability", "GITHUB_TOKEN with write-all", pipeline.file_path, line),
                )
            )
        elif isinstance(perms, dict):
            writes = sorted(
                str(k)
                for k, v in perms.items()
                if str(v).strip() == "write" and str(k) != "id-token"
            )
            if writes:
                caps.append(
                    (
                        "write-token",
                        PathHop(
                            "capability",
                            f"GITHUB_TOKEN can write: {', '.join(writes)}",
                            pipeline.file_path,
                            line,
                        ),
                    )
                )
        if (isinstance(perms, dict) and str(perms.get("id-token", "")).strip() == "write") or (
            isinstance(perms, str) and perms.strip() == "write-all"
        ):
            caps.append(
                (
                    "oidc",
                    PathHop(
                        "capability",
                        "Can mint OIDC tokens (cloud federation / trusted publishing)",
                        pipeline.file_path,
                        line,
                    ),
                )
            )
        if is_self_hosted(job):
            caps.append(
                (
                    "runner",
                    PathHop(
                        "capability",
                        f"Runs on a self-hosted runner ({', '.join(job.runs_on)}): persistence",
                        pipeline.file_path,
                        job.line,
                    ),
                )
            )
        cache_line = _writable_cache(pipeline, job)
        if cache_line and job.reachable_from_untrusted:
            caps.append(
                (
                    "cache",
                    PathHop(
                        "capability",
                        "Can write the Actions cache (poisoning risk for later trusted jobs)",
                        pipeline.file_path,
                        cache_line,
                    ),
                )
            )
        if publishes(job):
            caps.append(
                (
                    "publish",
                    PathHop(
                        "capability", "Publishes a release/package", pipeline.file_path, job.line
                    ),
                )
            )
    if pipeline.platform == "azure" and is_self_hosted_pool(job):
        caps.append(
            (
                "runner",
                PathHop(
                    "capability",
                    f"Runs on a self-hosted agent pool ({', '.join(job.runs_on)}): persistence",
                    pipeline.file_path,
                    job.line,
                ),
            )
        )
    return caps


_IMPACT = {
    "secrets": "exfiltrate the listed secrets",
    "write-token": "push code, tags or releases with the job token",
    "oidc": "obtain cloud credentials / publish packages via OIDC",
    "publish": "ship a malicious release or package",
    "runner": "persist on the self-hosted runner and attack later jobs",
    "cache": "poison caches consumed by trusted workflows",
}


_SCOPES_RE = re.compile(r"^GITHUB_TOKEN can write: (.+)$")


def _impact(kind: str, hop: PathHop) -> str:
    """What the capability allows; a token without `contents: write` cannot push."""
    m = _SCOPES_RE.match(hop.description)
    if kind == "write-token" and m and "contents" not in m.group(1).split(", "):
        return f"change the repository's {m.group(1)} with the job token"
    return _IMPACT[kind]


def _job_path(
    pipeline: Pipeline,
    job: Job,
    entry: PathHop,
    footholds: list[Finding],
    caps: list[tuple[str, PathHop]],
    limited: bool = False,
) -> AttackPath:
    footholds = sorted(footholds, key=lambda f: f.sort_key())
    lead = footholds[0]
    cap_kinds = [k for k, _ in caps]
    strong = any(k in STRONG for k in cap_kinds)
    confidence = min(f.confidence for f in footholds)
    severity = (
        Severity.CRITICAL
        if strong and (job.reachable_from_untrusted or "secrets" in cap_kinds)
        else Severity.HIGH
    )
    if limited:
        severity = Severity.HIGH
    if job.approval_gate and not job.guard:
        confidence = min(confidence, Confidence.MEDIUM)
        entry = PathHop(
            entry.label,
            f"{entry.description} (behind a {job.approval_gate})",
            entry.file_path,
            entry.line,
        )
    if job.guard:
        # A recognized guard (fork check, maintainer or actor gate) keeps
        # outsiders out: the route needs a trusted user or a guard bypass.
        confidence = Confidence.LOW
        severity = Severity.HIGH if strong else Severity.MEDIUM
        entry = PathHop(
            entry.label,
            f"{entry.description}, but the job is guarded by a {job.guard} "
            "(trusted users only unless the guard can be bypassed)",
            entry.file_path,
            entry.line,
        )
    hops = [entry]
    for f in footholds[:3]:
        hops.append(
            PathHop(
                "foothold",
                f"{f.rule_id} {f.kind}: {FOOTHOLD_KINDS[f.kind]}",
                f.file_path,
                f.line,
            )
        )
    hops.extend(h for _, h in caps)
    return AttackPath(
        title=f"{lead.kind} in '{job.name}' -> {', '.join(cap_kinds)}",
        severity=severity,
        confidence=confidence,
        entry=entry.description,
        hops=hops,
        impact=[_impact(k, hop) for k, hop in caps],
        finding_fingerprints=[f.fingerprint for f in footholds],
        job=job.name,
        environment=job.environment,
        cloud_identities=_cloud_identities(job) if {"oidc", "secrets"} & set(cap_kinds) else [],
    )


def _cloud_identities(job: Job) -> list[tuple[str, str]]:
    """The cloud roles the job's login steps name in plain text."""
    found = []
    for step in job.steps:
        login = _CLOUD_LOGINS.get(step.uses.name.lower()) if step.uses else None
        if login:
            provider, key = login
            identity = str(step.with_.get(key) or "").strip()
            if identity and "${{" not in identity:
                found.append((provider, identity))
    return list(dict.fromkeys(found))


def _workflow_keys(p: Pipeline) -> set[str]:
    base = posixpath.basename(p.file_path)
    stem = base.rsplit(".", 1)[0]
    return {k for k in (p.name, base, stem) if k}


def _artifact_chains(pipelines: list[Pipeline]) -> list[AttackPath]:
    """pull_request (uploads artifact) → workflow_run (downloads, then runs code)."""
    github = [p for p in pipelines if p.platform == "github"]
    paths: list[AttackPath] = []
    for down in github:
        wr = next((t for t in down.triggers if t.event == "workflow_run"), None)
        if wr is None:
            continue
        watched = wr.qualifiers.get("workflows")
        names = (
            {str(w) for w in watched}
            if isinstance(watched, list)
            else ({str(watched)} if watched else set())
        )
        for up in github:
            if up is down or not (_workflow_keys(up) & names):
                continue
            pr = next(
                (t for t in up.triggers if t.event in ("pull_request", "pull_request_target")),
                None,
            )
            if pr is None:
                continue
            # Under pull_request the fork's own workflow code builds the
            # artifact. Under pull_request_target the base branch's code does,
            # so the artifact is attacker-built only if that job first checks
            # out PR code.
            upload = next(
                (
                    (j, s)
                    for j in up.jobs
                    for i, s in enumerate(j.steps)
                    if is_artifact_upload(s)
                    and (
                        pr.event == "pull_request"
                        or any(is_pr_head_checkout(prev) for prev in j.steps[:i])
                    )
                ),
                None,
            )
            if upload is None:
                continue
            for job in down.jobs:
                if job.guard or "workflow_run" not in job_events(down, job):
                    continue
                dl_index = next(
                    (
                        i
                        for i, s in enumerate(job.steps)
                        if is_artifact_download(s) and not artifact_outside_workspace(s)
                    ),
                    None,
                )
                if dl_index is None:
                    continue
                download = job.steps[dl_index]
                runner = next((s for s in job.steps[dl_index + 1 :] if s.run), None)
                if runner is None:
                    continue
                caps = _capabilities(down, job)
                if not caps:
                    continue
                cap_kinds = [k for k, _ in caps]
                hops = [
                    PathHop(
                        "entry",
                        f"An outsider opens a pull request, running '{up.name or up.file_path}' "
                        "on their code",
                        up.file_path,
                        pr.line,
                    ),
                    PathHop(
                        "foothold",
                        f"Attacker-built output is uploaded as an artifact (job '{upload[0].name}')",
                        up.file_path,
                        upload[1].line,
                    ),
                    PathHop(
                        "pivot",
                        f"Privileged workflow_run job '{job.name}' downloads that artifact",
                        down.file_path,
                        download.line,
                    ),
                    PathHop(
                        "pivot",
                        f"…and then runs step '{runner.name}' in the same workspace",
                        down.file_path,
                        runner.line,
                    ),
                ] + [h for _, h in caps]
                paths.append(
                    AttackPath(
                        title=(
                            f"artifact poisoning: '{posixpath.basename(up.file_path)}' -> "
                            f"'{posixpath.basename(down.file_path)}' -> {', '.join(cap_kinds)}"
                        ),
                        severity=Severity.CRITICAL
                        if any(k in STRONG for k in cap_kinds)
                        else Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        entry=hops[0].description,
                        hops=hops,
                        impact=[_IMPACT[k] for k in cap_kinds],
                        job=job.name,
                        environment=job.environment,
                        cloud_identities=_cloud_identities(job)
                        if {"oidc", "secrets"} & set(cap_kinds)
                        else [],
                    )
                )
    return paths

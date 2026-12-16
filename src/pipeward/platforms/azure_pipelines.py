"""Azure Pipelines parser: ``azure-pipelines*.yml`` → normalized Pipeline.

Normalizes the three Azure layouts (``stages → jobs → steps``, ``jobs →
steps`` and top-level ``steps``), including deployment jobs, into the shared
model. Inline scripts (``script``/``bash``/``pwsh``/``powershell`` steps and
the inline-script inputs of Bash/PowerShell/AzureCLI tasks) become run steps,
so platform-agnostic rules (curl|bash, secret echo, plaintext secrets) apply
unchanged; Azure-specific rules handle macro injection and repository
resources.

Trust model: PR validation (``pr:``, enabled by default for GitHub-hosted
repositories unless ``pr: none``) runs contributor code but, by default,
without secrets for fork builds — so PR-triggered jobs are *untrusted-input*
but not privileged, mirroring GitHub's ``pull_request``.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

from pipeward.core.models import ImageRef, IncludeRef, Job, Pipeline, Step, Trigger
from pipeward.platforms.base import (
    ParseError,
    Platform,
    as_str_dict,
    item_line,
    key_line,
    load_yaml,
    value_line,
)

AZURE_FILE_RE = re.compile(r"^azure-pipelines[\w.-]*\.ya?ml$", re.IGNORECASE)
# Azure DevOps lets a pipeline live under any name. YAML files in directories
# named like these are candidates, scanned only when their content carries
# Azure-specific syntax (so Concourse, Ansible or plain config files are not).
AZURE_DIR_HINTS = frozenset(
    {"azure-pipelines", ".azuredevops", "azuredevops", ".pipelines", "pipelines", "azure", "ado"}
)
AZURE_MARKERS = [
    re.compile(r"^\s*-?\s*task:\s*[\w.-]+@\d+", re.M),  # - task: PublishBuildArtifacts@1
    re.compile(r"^\s*vmImage:\s*\S", re.M),
    re.compile(r"^\s*-\s*(stage|job|deployment):\s*\S", re.M),
    re.compile(r"\$\((Build|System|Agent|Pipeline|Release)\.\w+", re.M),
    re.compile(r"\$\{\{\s*parameters\.", re.M),
    re.compile(r"^\s*-\s*template:\s*\S+\.ya?ml", re.M),
    re.compile(r"^extends:\s*\n\s+template:", re.M),
]
SCRIPT_KEYS = ("script", "bash", "pwsh", "powershell")
TASK_INLINE_INPUTS = ("script", "inlineScript", "Script")


class AzurePipelinesPlatform(Platform):
    name = "azure"

    def matches(self, rel_path: str) -> bool:
        base = posixpath.basename(rel_path)
        if AZURE_FILE_RE.match(base):
            return True
        return bool(re.search(r"(^|/)\.azure-pipelines/[^/]+\.ya?ml$", rel_path))

    def candidate(self, rel_path: str) -> bool:
        if not rel_path.lower().endswith((".yml", ".yaml")):
            return False
        dirs = {d.lower() for d in rel_path.split("/")[:-1]}
        return bool(dirs & AZURE_DIR_HINTS)

    def sniff(self, text: str) -> bool:
        return any(marker.search(text) for marker in AZURE_MARKERS)

    def parse(self, text: str, rel_path: str) -> Pipeline:
        data = load_yaml(text, rel_path)
        if not isinstance(data, dict):
            raise ParseError(f"{rel_path}: azure pipeline root is not a mapping")

        pipeline = Pipeline(
            platform="azure",
            file_path=rel_path,
            name=str(data.get("name") or ""),
            flavor="azure",
            capabilities=frozenset({"images", "shell-variables"}),
            env=_variables(data.get("variables")),
        )
        if "variables" in data:
            pipeline.env_line = key_line(data, "variables")
        self._triggers(data, pipeline)
        self._resources(data, pipeline)

        pr_enabled = any(t.untrusted_input for t in pipeline.triggers)
        root_pool = data.get("pool")

        if isinstance(data.get("stages"), list):
            for si, stage in enumerate(data["stages"]):
                if not isinstance(stage, dict):
                    continue
                stage_name = str(stage.get("stage", f"stage{si}"))
                for job in self._jobs(stage.get("jobs"), f"stages[{si}]", stage_name, root_pool):
                    pipeline.jobs.append(job)
        if isinstance(data.get("jobs"), list):
            pipeline.jobs.extend(self._jobs(data["jobs"], "", "", root_pool))
        if isinstance(data.get("steps"), list):
            job = Job(name="pipeline", line=key_line(data, "steps"), key_path="steps")
            job.runs_on = _pool_labels(root_pool)
            job.steps = self._steps(data["steps"], "steps")
            pipeline.jobs.append(job)

        for job in pipeline.jobs:
            job.events = frozenset(t.event for t in pipeline.triggers)
            if pr_enabled:
                job.untrusted_reason = (
                    "PR validation build: the PR author controls the code, branch "
                    "name and commit message this job processes"
                )
        if not pipeline.jobs and "extends" not in data:
            pipeline.warnings.append("no jobs or steps found in Azure pipeline")
        return pipeline

    # -- sections -----------------------------------------------------------------

    def _triggers(self, data: dict, pipeline: Pipeline) -> None:
        trigger = data.get("trigger")
        if not (isinstance(trigger, str) and trigger.strip().lower() == "none"):
            pipeline.triggers.append(
                Trigger(event="push", line=key_line(data, "trigger", 1) if "trigger" in data else 1)
            )
        pr = data.get("pr")
        if "pr" in data and isinstance(pr, str) and pr.strip().lower() == "none":
            return
        pipeline.triggers.append(
            Trigger(
                event="pr",
                line=key_line(data, "pr", 1) if "pr" in data else 1,
                qualifiers={"implicit": "pr" not in data},
                untrusted_input=True,
            )
        )

    def _resources(self, data: dict, pipeline: Pipeline) -> None:
        resources = data.get("resources")
        if isinstance(resources, dict):
            repos = resources.get("repositories")
            if isinstance(repos, list):
                for i, repo in enumerate(repos):
                    if not isinstance(repo, dict) or repo.get("type") == "self":
                        continue
                    pipeline.includes.append(
                        IncludeRef(
                            "repository",
                            str(repo.get("name", repo.get("repository", "?"))),
                            str(repo["ref"]) if "ref" in repo else None,
                            item_line(repos, i, 1),
                        )
                    )
        extends = data.get("extends")
        if isinstance(extends, dict) and isinstance(extends.get("template"), str):
            tmpl = extends["template"]
            if "@" in tmpl:
                pipeline.warnings.append(
                    f"extends template '{tmpl}' comes from a repository resource; "
                    "its content is not analyzed"
                )

    def _jobs(self, node: Any, prefix: str, stage: str, root_pool: Any) -> list[Job]:
        if not isinstance(node, list):
            return []
        jobs: list[Job] = []
        for ji, jnode in enumerate(node):
            if not isinstance(jnode, dict):
                continue
            jname = str(jnode.get("job") or jnode.get("deployment") or f"job{ji}")
            name = f"{stage}.{jname}" if stage else jname
            key_path = f"{prefix + '.' if prefix else ''}jobs[{ji}]"
            job = Job(
                name=name,
                line=item_line(node, ji, 1),
                key_path=key_path,
                env=_variables(jnode.get("variables")),
                condition=str(jnode["condition"]) if "condition" in jnode else None,
            )
            pool = jnode.get("pool", root_pool)
            job.runs_on = _pool_labels(pool)
            container = jnode.get("container")
            # A bare name refers to a resources.containers alias; anything with a
            # registry path or tag is an inline image reference.
            if isinstance(container, str) and ("/" in container or ":" in container):
                job.images.append(ImageRef(container, value_line(jnode, "container"), "container"))
            elif isinstance(container, dict) and isinstance(container.get("image"), str):
                job.images.append(
                    ImageRef(container["image"], value_line(container, "image"), "container")
                )
            steps_node = jnode.get("steps")
            if steps_node is None and isinstance(jnode.get("strategy"), dict):
                steps_node = _deployment_steps(jnode["strategy"])
            job.steps = self._steps(steps_node, f"{key_path}.steps")
            jobs.append(job)
        return jobs

    def _steps(self, node: Any, key_path: str) -> list[Step]:
        if not isinstance(node, list):
            return []
        steps: list[Step] = []
        for i, snode in enumerate(node):
            if not isinstance(snode, dict):
                continue
            line = item_line(node, i, 1)
            run_key = next((k for k in SCRIPT_KEYS if k in snode), None)
            run: str | None = None
            run_line = 0
            shell = None
            if run_key:
                run = str(snode[run_key])
                run_line = key_line(snode, run_key, line)
                shell = run_key
            elif isinstance(snode.get("task"), str):
                inputs = snode.get("inputs")
                if isinstance(inputs, dict):
                    for k in TASK_INLINE_INPUTS:
                        if isinstance(inputs.get(k), str):
                            run = str(inputs[k])
                            run_line = key_line(inputs, k, line)
                            shell = snode["task"]
                            break
            name = str(
                snode.get("displayName")
                or snode.get("task")
                or (f"{run_key}[{i}]" if run_key else f"step[{i}]")
            )
            steps.append(
                Step(
                    name=name,
                    line=line,
                    key_path=f"{key_path}[{i}]",
                    index=i,
                    run=run,
                    run_line=run_line,
                    env=as_str_dict(snode.get("env")),
                    with_=as_str_dict(snode.get("inputs")),
                    shell=shell,
                    condition=str(snode["condition"]) if "condition" in snode else None,
                )
            )
        return steps


def _deployment_steps(strategy: dict) -> Any:
    """Flatten runOnce/rolling/canary lifecycle hooks into one step list."""
    out: list[Any] = []
    for strat in strategy.values():
        if not isinstance(strat, dict):
            continue
        for hook in ("preDeploy", "deploy", "routeTraffic", "postRouteTraffic"):
            node = strat.get(hook)
            if isinstance(node, dict) and isinstance(node.get("steps"), list):
                out.extend(node["steps"])
    return out


def _variables(node: Any) -> dict[str, Any]:
    if isinstance(node, dict):
        return as_str_dict(node)
    out: dict[str, Any] = {}
    if isinstance(node, list):
        for entry in node:
            if isinstance(entry, dict) and "name" in entry and "value" in entry:
                out[str(entry["name"])] = entry["value"]
    return out


def _pool_labels(pool: Any) -> list[str]:
    if pool is None:
        return []
    if isinstance(pool, str):
        return [f"pool:{pool}"]
    if isinstance(pool, dict):
        if "vmImage" in pool:
            return [str(pool["vmImage"])]
        if "name" in pool:
            return [f"pool:{pool['name']}"]
    return []


def is_self_hosted_pool(job: Job) -> bool:
    """A named agent pool (not a Microsoft-hosted vmImage) is self-hosted.

    `pool: server` is the agentless pool (no machine runs the job), and the
    hosted pool is named "Azure Pipelines": neither is a self-hosted agent.
    """
    return any(
        label.startswith("pool:")
        and "azure pipelines" not in label.lower()
        and label[len("pool:") :].strip().lower() != "server"
        for label in job.runs_on
    )

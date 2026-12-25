"""R3 — Action / image pinning.

A third-party action referenced by tag or branch (``@v3``, ``@main``) is a
mutable reference: whoever controls that repository (or compromises it) can
change what your pipeline executes. Pinning to a full commit SHA removes the
hijack vector at the cost of manual updates — a tradeoff the report states
rather than hiding.
"""

from __future__ import annotations

import re

from pipeward.core.models import (
    SHA40_RE,
    Confidence,
    Finding,
    ImageRef,
    IncludeRef,
    Pipeline,
    RuleMeta,
    ScanConfig,
    Severity,
)
from pipeward.rules.common import capped_confidence

RULES = [
    RuleMeta(
        rule_id="R3",
        name="Action / image pinning",
        summary=(
            "Actions, container images, GitLab includes/components, Jenkins "
            "shared libraries and Azure repository resources referenced by "
            "mutable tags or branches instead of commit SHAs / digests — a "
            "supply-chain hijack vector, weighted by first- vs third-party "
            "publisher."
        ),
        fp_note=(
            "SHA pinning trades away automatic updates; pair it with an "
            "update bot. First-party (actions/, github/) references are "
            "lower urgency, not zero."
        ),
    )
]

DEFAULT_FIRST_PARTY_PREFIXES = ("actions/", "github/")

SHA_REMEDIATION = (
    "Pin to a full commit SHA (uses: owner/action@<40-hex-sha> with a version "
    "comment) and update via a dependency bot; tags and branches are mutable. "
    "On GitHub, a lockfile made by `gh actions-lock` pins actions as well."
)


def _is_first_party(raw: str, config: ScanConfig) -> bool:
    prefixes = DEFAULT_FIRST_PARTY_PREFIXES + tuple(config.trusted_action_prefixes)
    return any(raw.lower().startswith(p.lower()) for p in prefixes)


def check(pipeline: Pipeline, config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = _external_config(pipeline)
    for job in pipeline.jobs:
        for step in job.steps:
            uses = step.uses
            if uses is None or uses.is_local:
                continue
            if uses.name.startswith("docker://"):
                if not uses.raw.count("@sha256:"):
                    findings.append(
                        _image_finding(
                            pipeline, job, uses.raw, uses.line, step.key_path, "docker uses"
                        )
                    )
                continue
            if uses.is_sha_pinned or uses.locked:
                continue
            first_party = _is_first_party(uses.raw, config)
            ref_desc = (
                f"@{uses.version}"
                if uses.version
                else "no version (defaults to the default branch)"
            )
            findings.append(
                Finding(
                    rule_id="R3",
                    kind="unpinned-first-party" if first_party else "unpinned-third-party",
                    message=(
                        f"{'First-party' if first_party else 'Third-party'} action "
                        f"'{uses.name}' is pinned to a mutable reference "
                        f"({ref_desc}). A compromised or retagged release changes "
                        "what this pipeline executes."
                    ),
                    remediation=SHA_REMEDIATION,
                    file_path=pipeline.file_path,
                    line=uses.line,
                    key_path=step.key_path + ".uses",
                    job_name=job.name,
                    step_name=step.name,
                    base_severity=Severity.MEDIUM if first_party else Severity.HIGH,
                    confidence=capped_confidence(pipeline, Confidence.HIGH),
                    evidence=f"uses: {uses.raw}",
                    untrusted_reachable=job.reachable_from_untrusted,
                )
            )
        for declared in job.images:
            image = _resolve_image_vars(declared, job.env, pipeline.env)
            if image is None or image.is_digest_pinned:
                continue
            if image.is_mutable_latest:
                findings.append(
                    _image_finding(
                        pipeline, job, image.image, image.line, job.key_path, image.context
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="R3",
                        kind="image-pinned-tag",
                        message=(
                            f"Container image '{image.image}' ({image.context}) uses a "
                            "version tag; tags are mutable, a digest "
                            "(@sha256:…) is immutable."
                        ),
                        remediation="Pin the image to a digest: image@sha256:<digest>.",
                        file_path=pipeline.file_path,
                        line=image.line,
                        key_path=job.key_path,
                        job_name=job.name,
                        base_severity=Severity.LOW,
                        confidence=capped_confidence(pipeline, Confidence.HIGH),
                        evidence=f"image: {image.image}",
                        untrusted_reachable=job.reachable_from_untrusted,
                    )
                )
    return findings


_VAR_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")


def _resolve_image_vars(image: ImageRef, *scopes: dict) -> ImageRef | None:
    """Substitute CI variables defined in the file into an image reference.

    `image: $LINT_IMAGE` with `variables: {LINT_IMAGE: alpine:3.20}` is judged
    as `alpine:3.20`. A variable defined elsewhere (project settings, an
    unresolved include) cannot be judged statically: no finding.
    """
    if "$" not in image.image:
        return image
    unresolved = False

    def sub(m: re.Match[str]) -> str:
        nonlocal unresolved
        for scope in scopes:
            value = scope.get(m.group(1))
            if isinstance(value, dict):  # GitLab `variables: {X: {value: …}}`
                value = value.get("value")
            if value is not None and "$" not in str(value):
                return str(value)
        unresolved = True
        return m.group(0)

    resolved = _VAR_RE.sub(sub, image.image)
    if unresolved:
        return None
    return ImageRef(resolved, image.line, image.context)


def _image_finding(
    pipeline: Pipeline, job, image: str, line: int, key_path: str, context: str
) -> Finding:
    return Finding(
        rule_id="R3",
        kind="image-mutable-latest",
        message=(
            f"Container image '{image}' ({context}) resolves to whatever "
            "'latest'/the untagged default points at — fully mutable supply-chain "
            "input to this job."
        ),
        remediation="Pin the image to an immutable digest: image@sha256:<digest>.",
        file_path=pipeline.file_path,
        line=line,
        key_path=key_path,
        job_name=job.name,
        base_severity=Severity.MEDIUM,
        confidence=capped_confidence(pipeline, Confidence.HIGH),
        evidence=f"image: {image}",
        untrusted_reachable=job.reachable_from_untrusted,
    )


SEMVER_FULL_RE = re.compile(r"^v?\d+\.\d+\.\d+([-+][\w.]+)?$")
BRANCHISH = {"main", "master", "develop", "dev", "trunk", "head", "latest", "~latest"}


def _include_finding(
    pipeline: Pipeline,
    inc: IncludeRef,
    kind: str,
    severity: Severity,
    confidence: Confidence,
    message: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id="R3",
        kind=kind,
        message=message,
        remediation=remediation,
        file_path=pipeline.file_path,
        line=inc.line,
        key_path=f"include.{inc.kind}",
        base_severity=severity,
        confidence=capped_confidence(pipeline, confidence),
        evidence=f"{inc.kind}: {inc.target}" + (f" @ {inc.ref}" if inc.ref else ""),
        untrusted_reachable=False,
    )


def _external_config(pipeline: Pipeline) -> list[Finding]:
    """Pipeline configuration pulled in from elsewhere at run time."""
    findings: list[Finding] = []
    for inc in pipeline.includes:
        ref = (inc.ref or "").strip()
        pinned_sha = bool(SHA40_RE.fullmatch(ref))
        if inc.kind == "remote":
            findings.append(
                _include_finding(
                    pipeline,
                    inc,
                    "include-remote",
                    Severity.HIGH,
                    Confidence.HIGH,
                    (
                        f"Pipeline configuration is fetched from a remote URL "
                        f"({inc.target}) every time the pipeline starts"
                        + (" over plaintext HTTP" if inc.target.startswith("http://") else "")
                        + ". Whoever controls that URL controls every job definition, "
                        "with no pinning or integrity check."
                    ),
                    "Vendor the file into the repository (include: local) or include it "
                    "from a project pinned to a commit SHA (include: project + ref: <sha>).",
                )
            )
        elif inc.kind == "project" and not pinned_sha:
            findings.append(
                _include_finding(
                    pipeline,
                    inc,
                    "include-unpinned",
                    Severity.MEDIUM,
                    Confidence.HIGH if not ref else Confidence.MEDIUM,
                    (
                        f"include: project '{inc.target}' is "
                        + (
                            "not pinned (defaults to the HEAD of its default branch)"
                            if not ref
                            else f"pinned to the mutable ref '{ref}'"
                        )
                        + ". Anyone who can push to that project changes this pipeline."
                    ),
                    "Pin project includes to a full commit SHA (ref: <40-hex-sha>).",
                )
            )
        elif inc.kind == "component" and not (pinned_sha or SEMVER_FULL_RE.match(ref)):
            findings.append(
                _include_finding(
                    pipeline,
                    inc,
                    "include-unpinned",
                    Severity.MEDIUM,
                    Confidence.HIGH,
                    (
                        f"CI/CD component '{inc.target}' is referenced at "
                        f"'{ref or '(no version)'}', a moving version — the component's "
                        "next release runs in this pipeline without review."
                    ),
                    "Reference components by a full semantic version (@1.2.3) or a commit SHA.",
                )
            )
        elif (
            inc.kind == "library"
            and not pinned_sha
            and (not ref or ref.lower() in BRANCHISH or not re.search(r"\d", ref))
        ):
            findings.append(
                _include_finding(
                    pipeline,
                    inc,
                    "unpinned-library",
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    (
                        f"Jenkins shared library '{inc.target}' is loaded "
                        + (
                            "at its configured default version (usually a branch)"
                            if not ref
                            else f"from the branch-like ref '{ref}'"
                        )
                        + ". Shared-library code runs inside every pipeline that loads "
                        "it — global libraries even outside the Groovy sandbox."
                    ),
                    "Load libraries at a tag or commit (@Library('name@<sha-or-tag>')) and "
                    "disallow default-version overrides in the library configuration.",
                )
            )
        elif inc.kind == "repository" and (not ref or ref.startswith("refs/heads/")):
            findings.append(
                _include_finding(
                    pipeline,
                    inc,
                    "unpinned-repository-resource",
                    Severity.MEDIUM,
                    Confidence.HIGH,
                    (
                        f"Repository resource '{inc.target}' is consumed at "
                        f"{'its default branch' if not ref else ref} — templates and "
                        "steps taken from it change whenever that branch moves."
                    ),
                    "Pin the repository resource to a tag (ref: refs/tags/<tag>) and "
                    "protect it, or vendor the template.",
                )
            )
    return findings

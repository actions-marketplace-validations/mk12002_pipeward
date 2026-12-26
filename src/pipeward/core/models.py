"""The normalized pipeline model and finding/report types.

Every platform parser (GitHub Actions, GitLab CI, Jenkins) emits the same
``Pipeline`` structure, so each detection rule is written once against the
normal form instead of once per platform. This module depends on nothing
else inside Pipeward.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


class Severity(IntEnum):
    """Base severity of a finding. Ordered so escalation is ``value + 1``."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def escalated(self) -> Severity:
        """One level up, capped at CRITICAL (trigger-context escalation)."""
        return Severity(min(self.value + 1, Severity.CRITICAL.value))

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


class Confidence(IntEnum):
    """How certain the rule is that the matched pattern is a real problem."""

    LOW = 0
    MEDIUM = 1
    HIGH = 2

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


class Priority(IntEnum):
    """Action priority. Lower value = more urgent, so ascending sort puts P0 first."""

    P0 = 0
    P1 = 1
    P2 = 2
    P3 = 3

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


@dataclass
class UsesRef:
    """A reference to an external action / reusable workflow (``uses:``)."""

    raw: str
    name: str  # e.g. "actions/checkout" or "./local/action"
    version: str | None  # text after "@", None if unversioned
    line: int
    # Trailing YAML comment on the uses: line (e.g. "v4.1.1" after a SHA pin).
    comment: str = ""
    # The repository's actions.lock fixes the commit GitHub runs for this reference.
    locked: bool = False
    locked_commit: str = ""

    @property
    def is_sha_pinned(self) -> bool:
        return bool(self.version and SHA40_RE.fullmatch(self.version))

    @property
    def is_local(self) -> bool:
        """An action or workflow in this repository (``$/`` is the self-repository syntax)."""
        return self.name.startswith(("./", ".\\", "$/"))

    @property
    def owner(self) -> str:
        return self.name.split("/", 1)[0] if "/" in self.name else self.name


@dataclass
class ImageRef:
    """A container image reference (job container, service, GitLab image, Jenkins agent)."""

    image: str
    line: int
    context: str  # "container" | "service" | "image" | "agent"

    @property
    def is_digest_pinned(self) -> bool:
        return "@sha256:" in self.image

    @property
    def tag(self) -> str | None:
        if self.is_digest_pinned:
            return None
        # split off registry:port carefully: tag is after the last ":" past the last "/"
        tail = self.image.rsplit("/", 1)[-1]
        return tail.split(":", 1)[1] if ":" in tail else None

    @property
    def is_mutable_latest(self) -> bool:
        """Untagged or ``:latest`` — fully mutable."""
        return not self.is_digest_pinned and (self.tag is None or self.tag == "latest")


@dataclass
class Step:
    """One executable step of a job, normalized across platforms."""

    name: str
    line: int
    key_path: str
    index: int = 0
    uses: UsesRef | None = None
    run: str | None = None
    run_line: int = 0  # line of the run/script scalar (approximate for blocks)
    env: dict[str, Any] = field(default_factory=dict)
    with_: dict[str, Any] = field(default_factory=dict)
    shell: str | None = None  # e.g. "bash", "groovy-double", "groovy-single"
    working_directory: str = ""  # GitHub `working-directory:` of a run step
    # For reusable-workflow call pseudo-steps: the job-level `secrets:` value
    # ("inherit", a mapping, or None).
    secrets: Any = None
    id: str | None = None  # step id (GitHub `id:`), used for output taint tracking
    condition: str | None = None  # step-level `if:`
    condition_line: int = 0

    def run_lines(self) -> list[tuple[int, str]]:
        """(approximate file line, text) for each line of the run script."""
        if not self.run:
            return []
        lines = self.run.splitlines() or [self.run]
        base = self.run_line or self.line
        if len(lines) > 1:
            # block scalar: content starts on the line after the key
            return [(base + 1 + i, ln) for i, ln in enumerate(lines)]
        return [(base, lines[0])]


@dataclass
class Trigger:
    """A pipeline trigger event with security-relevant classification."""

    event: str
    line: int = 0
    qualifiers: dict[str, Any] = field(default_factory=dict)
    # attacker-controllable input reaches the run AND it executes with access
    # to secrets / a privileged token (e.g. pull_request_target, workflow_run)
    untrusted_privileged: bool = False
    # attacker-controllable input reaches the run at all (includes pull_request)
    untrusted_input: bool = False


@dataclass
class Job:
    """A job: a set of steps that run together under one permission context."""

    name: str
    line: int
    key_path: str
    permissions: Any = None  # platform-shaped override ("write-all" | dict | None)
    permissions_line: int = 0
    steps: list[Step] = field(default_factory=list)
    condition: str | None = None
    runs_on: list[str] = field(default_factory=list)
    images: list[ImageRef] = field(default_factory=list)
    env: dict[str, Any] = field(default_factory=dict)
    matrix: bool = False
    condition_line: int = 0
    needs: list[str] = field(default_factory=list)
    outputs: dict[str, Any] = field(default_factory=dict)  # job outputs (GitHub)
    # Computed at parse time from the pipeline's triggers; input to risk escalation.
    reachable_from_untrusted: bool = False
    untrusted_reason: str = ""
    # Events this job can actually run on after its `if:` filter (None = all).
    events: frozenset[str] | None = None
    # A recognized mitigating guard in the job's `if:` (fork check, actor gate).
    guard: str = ""
    # GitHub `environment:` name (protected environments can require approval).
    environment: str = ""
    # A human-approval gate that does not by itself keep outsiders out (a
    # maintainer-applied label, a deployment environment): lowers confidence
    # but the route stays reachable.
    approval_gate: str = ""
    # GitHub `cache-mode:` in effect (job over workflow); "" when not declared.
    cache_mode: str = ""


@dataclass
class Pipeline:
    """The normalized pipeline: what every platform parser emits."""

    platform: str  # rule family: "github" | "gitlab" | "jenkins" | "azure"
    file_path: str  # POSIX-style path relative to the scan root
    name: str = ""  # workflow display name (GitHub `name:`), used for workflow_run linking
    # Dialect within the family: "github", "forgejo", "gitea", "composite-action",
    # "reusable-workflow"… Rules key off `platform`; flavor refines messages.
    flavor: str = ""
    triggers: list[Trigger] = field(default_factory=list)
    permissions: Any = None  # top-level permissions (platforms that support it)
    permissions_line: int = 0
    env: dict[str, Any] = field(default_factory=dict)
    env_line: int = 1  # line of the top-level env:/variables: key
    jobs: list[Job] = field(default_factory=list)
    # what the platform can express; rules skip checks the platform can't answer
    capabilities: frozenset[str] = frozenset()
    # "full" for YAML platforms, "best-effort" for Jenkins/Groovy structural parse
    fidelity: str = "full"
    warnings: list[str] = field(default_factory=list)
    # External configuration pulled in at run time (GitLab include:, Jenkins
    # @Library, Azure resources.repositories / extends).
    includes: list[IncludeRef] = field(default_factory=list)
    # Declared inputs (workflow_call / composite action) → line.
    inputs: dict[str, int] = field(default_factory=dict)
    # Inputs that a caller elsewhere in the scanned tree feeds with
    # attacker-controllable data (filled by the engine's cross-file link pass).
    tainted_inputs: dict[str, str] = field(default_factory=dict)
    # Free-form link notes from the cross-file pass ("called from …").
    linked_from: list[str] = field(default_factory=list)
    # Platform-specific facts other files inherit (e.g. GitLab `workflow:` rules
    # that also govern jobs in locally included files).
    meta: dict[str, Any] = field(default_factory=dict)

    def untrusted_privileged_triggers(self) -> list[Trigger]:
        return [t for t in self.triggers if t.untrusted_privileged]

    def trigger_events(self) -> set[str]:
        return {t.event for t in self.triggers}


@dataclass
class IncludeRef:
    """Externally sourced pipeline configuration (include / shared library / template repo)."""

    kind: (
        str  # "remote" | "project" | "component" | "template" | "local" | "library" | "repository"
    )
    target: str
    ref: str | None
    line: int


@dataclass(frozen=True)
class RuleMeta:
    """Catalog entry for ``pipeward rules list`` and the SARIF rules array."""

    rule_id: str
    name: str
    summary: str
    fp_note: str


@dataclass
class ScanConfig:
    """User-supplied scan configuration."""

    platforms: frozenset[str] = frozenset(
        {"github", "gitlab", "jenkins", "azure", "forgejo", "gitea"}
    )
    trusted_action_prefixes: tuple[str, ...] = ()
    quiet: bool = False
    # Repo-relative glob patterns excluded from discovery (fnmatch, `**` ok).
    exclude: tuple[str, ...] = ()
    # Rule ids (R3) or check kinds (unverified-download) that are switched off.
    disabled: frozenset[str] = frozenset()
    # Fingerprints accepted by a baseline file: reported, not scored or gated.
    baseline: frozenset[str] = frozenset()
    # Override the packaged known-vulnerable-action snapshot (e.g. a copy
    # refreshed by `pipeward update`). None uses the bundled snapshot.
    advisory_db_path: str | None = None


@dataclass
class Finding:
    """One traceable detection: rule + evidence at a concrete file:line."""

    rule_id: str
    kind: str  # stable slug for the specific check, e.g. "expression-injection"
    message: str
    remediation: str
    file_path: str
    line: int
    key_path: str
    base_severity: Severity
    confidence: Confidence
    evidence: str = ""
    job_name: str | None = None
    step_name: str | None = None
    untrusted_reachable: bool = False
    # R1 findings are exempt: their base severity already encodes trigger context.
    escalatable: bool = True
    # False when an injection source is syntactically untrusted but not actually
    # controllable by an outside attacker (payload the event does not carry, a
    # workflow_run branch pinned by an exact filter, fork-empty pull_requests):
    # such a finding must not seed an attack path. Default True.
    source_controllable: bool = True
    # Filled in by core.risk.assess():
    severity: Severity | None = None
    escalated: bool = False
    priority: Priority | None = None

    def sort_key(self) -> tuple:
        return (
            self.priority if self.priority is not None else Priority.P3,
            self.file_path,
            self.job_name or "",
            self.rule_id,
            self.line,
            self.kind,
            self.message,
        )

    @property
    def fingerprint(self) -> str:
        """Stable identity for baselines and SARIF dedup.

        Deliberately excludes the line number so a baseline survives
        unrelated edits that shift lines; includes the evidence text so two
        distinct issues in one step stay distinct.
        """
        evidence = re.sub(r"\s+", " ", self.evidence).strip()
        raw = "|".join(
            (
                self.rule_id,
                self.kind,
                self.file_path,
                self.job_name or "",
                self.key_path,
                evidence,
            )
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["base_severity"] = self.base_severity.name
        d["confidence"] = self.confidence.name
        d["severity"] = self.severity.name if self.severity is not None else None
        d["priority"] = self.priority.name if self.priority is not None else None
        d["fingerprint"] = self.fingerprint
        d.pop("escalatable", None)
        d.pop("source_controllable", None)
        return d


@dataclass
class PathHop:
    """One step of an attack path: where it happens and what the attacker gains."""

    label: str  # "entry" | "foothold" | "pivot" | "capability" | "impact"
    description: str
    file_path: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AttackPath:
    """A chained, end-to-end exploitation route assembled from findings and
    pipeline structure: untrusted entry → code-execution foothold → the
    capabilities that foothold can reach (secrets, tokens, publishing)."""

    title: str
    severity: Severity
    confidence: Confidence
    entry: str
    hops: list[PathHop]
    impact: list[str]
    finding_fingerprints: list[str] = field(default_factory=list)
    job: str = ""
    # (provider, identity) pairs the job logs in as, for tools that continue the
    # route into the cloud or the cluster. A name kept in a variable is not known.
    cloud_identities: list[tuple[str, str]] = field(default_factory=list)
    environment: str = ""

    @property
    def id(self) -> str:
        raw = self.title + "|" + "|".join(f"{h.file_path}:{h.line}:{h.label}" for h in self.hops)
        return "AP-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]

    def sort_key(self) -> tuple:
        first = self.hops[0] if self.hops else PathHop("", "", "", 0)
        return (
            -self.severity.value,
            -self.confidence.value,
            first.file_path,
            first.line,
            self.title,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.name,
            "confidence": self.confidence.name,
            "entry": self.entry,
            "hops": [h.to_dict() for h in self.hops],
            "impact": self.impact,
            "finding_fingerprints": self.finding_fingerprints,
            "job": self.job,
            "environment": self.environment,
            "cloud_identities": [
                {"provider": provider, "identity": identity}
                for provider, identity in self.cloud_identities
            ],
        }


@dataclass
class Report:
    """Scan result: findings plus scoring and provenance metadata."""

    tool: str
    version: str
    target: str
    generated_at: str
    platforms: list[str]
    files_scanned: list[str]
    skipped: list[dict[str, str]]
    findings: list[Finding]
    score: int | None  # None: nothing was analyzed
    score_formula: str
    priority_counts: dict[str, int]
    # Findings dropped by inline `# pipeward: ignore[...]` comments.
    suppressed: list[dict[str, Any]] = field(default_factory=list)
    grade: str = ""
    file_scores: dict[str, int] = field(default_factory=dict)
    attack_paths: list[AttackPath] = field(default_factory=list)
    # Findings accepted by a baseline file: reported, never scored or gated.
    baselined: list[Finding] = field(default_factory=list)
    # "complete", "partial" (some files could not be read) or "none" (nothing analyzed).
    coverage: str = "complete"
    unread: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        """The score in words. Never a pass for something that was not analyzed."""
        if self.coverage == "none":
            return "not analyzed"
        if self.coverage == "partial":
            return f"{self.score}/100 (partial: {len(self.unread)} file(s) could not be read)"
        return f"{self.score}/100 (grade {self.grade or '-'})"

    @property
    def coverage_note(self) -> str:
        """Why the result is not complete, or an empty string."""
        if self.coverage == "none" and not self.files_scanned:
            return (
                "No pipeline file was found, so this result says nothing about the project. "
                "Pipeward looks for .github/workflows/*.yml, action.yml, .gitlab-ci.yml, "
                "Jenkinsfile, azure-pipelines.yml, .forgejo/workflows and .gitea/workflows."
            )
        if self.coverage != "complete":
            shown = ", ".join(self.unread[:3]) + (" ..." if len(self.unread) > 3 else "")
            return f"Could not be read, so not checked: {shown}"
        return ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": {"name": self.tool, "version": self.version},
            "generated_at": self.generated_at,
            "target": self.target,
            "platforms": self.platforms,
            "files_scanned": self.files_scanned,
            "skipped": self.skipped,
            "summary": {
                "score": self.score,
                "grade": self.grade,
                "coverage": self.coverage,
                "files_unread": self.unread,
                "score_formula": self.score_formula,
                "priority_counts": self.priority_counts,
                "findings_total": len(self.findings),
                "files_total": len(self.files_scanned),
                "suppressed_total": len(self.suppressed),
                "baselined_total": len(self.baselined),
                "attack_paths_total": len(self.attack_paths),
            },
            "file_scores": self.file_scores,
            "attack_paths": [p.to_dict() for p in self.attack_paths],
            "findings": [f.to_dict() for f in self.findings],
            "suppressed": self.suppressed,
            "baselined": [f.to_dict() for f in self.baselined],
        }

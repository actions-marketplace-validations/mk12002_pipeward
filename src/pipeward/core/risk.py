"""Risk scoring: severity escalation, P0–P3 priority, and the 0–100 score.

The core insight encoded here: pipeline risk is contextual. The same
misconfiguration is far more dangerous inside a job reachable from an
untrusted trigger, so trigger-context escalation is applied first and is
first-class, then priority is a deterministic function of
(effective severity, confidence, corroborating rules on the same job).
"""

from __future__ import annotations

from collections import defaultdict

from pipeward.core.models import Confidence, Finding, Priority, Severity

SEVERITY_TO_PRIORITY: dict[Severity, Priority] = {
    Severity.CRITICAL: Priority.P0,
    Severity.HIGH: Priority.P1,
    Severity.MEDIUM: Priority.P2,
    Severity.LOW: Priority.P3,
    Severity.INFO: Priority.P3,
}

# Hygiene-class kinds never participate in (or receive) the corroboration bump:
# a first-party action on a tag next to a real issue should not become a P0.
HYGIENE_KINDS = {
    "unpinned-first-party",
    "image-pinned-tag",
    "image-mutable-latest",
    "parse-error",
}

# Findings that describe what an attacker would *gain* in a job (secrets, OIDC,
# a write token, a self-hosted runner), not a way *in*. Two of them together are
# still no exploit, so they cannot corroborate each other into P0: at least one
# foothold (injection, pwn-request, unpinned code, curl|sh…) must take part.
# Footholds and gains are linked explicitly by attack paths.
EXPOSURE_KINDS = {
    "secret-untrusted-context",
    "oidc-untrusted",
    "secrets-inherit",
    "broad-write",
    "write-all",
    "missing-permissions",
    "overprovisioned-secrets",
    "self-hosted-pr",
    "dangerous-trigger",
    "credential-persistence",
    "pr-context-credentials",
    "secret-cli-arg",
}

SCORE_WEIGHTS: dict[Priority, int] = {
    Priority.P0: 50,
    Priority.P1: 20,
    Priority.P2: 5,
    Priority.P3: 1,
}

SCORE_FORMULA = (
    "file score = max(0, 100 - sum over each (check, priority) group of "
    "w * min(2, 1 + (n - 1)/4)) per pipeline file, w = 50/20/5/1 for P0/P1/P2/P3 "
    "and n = findings in the group (repeats count at quarter weight, at most "
    "double); "
    "repository score = the weakest file's score (an attacker needs one way in); "
    "INFO and baselined findings excluded; if a file could not be read, the score is at "
    "most 99 and there is no grade"
)

GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))


def assess(findings: list[Finding]) -> list[Finding]:
    """Compute effective severity and priority for every finding, then sort.

    Deterministic, in this order:
      1. Trigger-context escalation: +1 severity inside an untrusted-reachable
         job (R1 findings exempt — their severity already encodes the trigger).
      2. R1 pwn-request synergy: CRITICAL when R2/R5 also fire on the same job
         (the classic secret-exfiltration setup).
      3. Severity → priority (CRITICAL=P0, HIGH=P1, MEDIUM=P2, LOW/INFO=P3).
      4. LOW confidence caps priority at P3: surface, don't block.
      5. Corroboration: >=2 distinct rules at MEDIUM+/MEDIUM+ on one job bump
         each participating finding one priority level, if at least one of
         them is a foothold (not only exposures such as secrets or OIDC).
    """
    for f in findings:
        if f.untrusted_reachable and f.escalatable and f.base_severity > Severity.INFO:
            f.severity = f.base_severity.escalated()
            f.escalated = f.severity != f.base_severity
        else:
            f.severity = f.base_severity
            f.escalated = False

    by_job: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        if f.job_name:
            by_job[(f.file_path, f.job_name)].append(f)

    for job_findings in by_job.values():
        rules_here = {f.rule_id for f in job_findings}
        if "R2" in rules_here or "R5" in rules_here:
            for f in job_findings:
                if f.rule_id == "R1" and f.kind == "pwn-request":
                    f.severity = Severity.CRITICAL
                    f.escalated = True

    for f in findings:
        if f.severity is None:  # set for every finding above; explicit, not assert
            raise RuntimeError(f"unassessed finding: {f.kind}")
        if f.confidence == Confidence.LOW:
            f.priority = Priority.P3
        else:
            f.priority = SEVERITY_TO_PRIORITY[f.severity]

    for job_findings in by_job.values():
        participants = [
            f
            for f in job_findings
            if f.severity is not None
            and f.severity >= Severity.MEDIUM
            and f.confidence >= Confidence.MEDIUM
            and f.kind not in HYGIENE_KINDS
        ]
        has_foothold = any(f.kind not in EXPOSURE_KINDS for f in participants)
        if has_foothold and len({f.rule_id for f in participants}) >= 2:
            for f in participants:
                if f.priority is None:
                    raise RuntimeError(f"unprioritized finding: {f.kind}")
                # Corroboration bumps one level, but P0 is reserved for
                # attacker-reachable criticals: on a trusted-trigger job it
                # floors at P1, so a pile of pinning + permission hygiene on a
                # manual-dispatch job never becomes a merge-blocking P0.
                floor = Priority.P0.value if f.untrusted_reachable else Priority.P1.value
                f.priority = Priority(max(floor, f.priority.value - 1))

    findings.sort(key=lambda f: f.sort_key())
    return findings


def score(findings: list[Finding]) -> int:
    """Pipeline security score 0–100 per SCORE_FORMULA. Higher is better."""
    groups: dict[tuple[str, Priority], int] = defaultdict(int)
    for f in findings:
        if f.severity == Severity.INFO or f.priority is None:
            continue
        groups[(f.kind, f.priority)] += 1
    penalty = sum(SCORE_WEIGHTS[p] * min(2.0, 1 + (n - 1) / 4) for (_, p), n in groups.items())
    return max(0, round(100 - penalty))


def priority_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {p.name: 0 for p in Priority}
    for f in findings:
        if f.priority is not None and f.severity != Severity.INFO:
            counts[f.priority.name] += 1
    return counts


def file_scores(findings: list[Finding], files: list[str]) -> dict[str, int]:
    """Per-file score (SCORE_FORMULA) for every scanned pipeline file."""
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_file[f.file_path].append(f)
    return {path: score(by_file.get(path, [])) for path in sorted(set(files))}


def repo_score(scores: dict[str, int]) -> int | None:
    """Weakest-link aggregate: the lowest file score (None when nothing was scored).

    A single exploitable workflow compromises the repository no matter how
    clean the others are, and — unlike a repository-wide penalty budget — the
    result does not saturate at 0 just because a monorepo has many files.
    """
    return min(scores.values()) if scores else None


def grade(value: int) -> str:
    """Letter grade for a 0–100 score: A ≥90, B ≥75, C ≥60, D ≥40, F below."""
    for threshold, letter in GRADES:
        if value >= threshold:
            return letter
    return "F"

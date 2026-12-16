"""R3 — Known-vulnerable actions.

Flags a ``uses:`` reference whose pinned version matches a published security
advisory or a known supply-chain compromise in Pipeward's offline advisory
snapshot (``pipeward/data/action_advisories.json``, refreshed by
``pipeward update``). This is the one *dynamic* rule: its verdict depends on
data that changes as the threat landscape does, while the detection logic and
wording stay fixed and offline.
"""

from __future__ import annotations

from pipeward.core.advisories import load_advisories, match
from pipeward.core.models import (
    Confidence,
    Finding,
    Pipeline,
    RuleMeta,
    ScanConfig,
    Severity,
)

# Part of the R3 (supply-chain / pinning) family defined in pinning.py, so this
# module contributes no separate RuleMeta — only the check below.
RULES: list[RuleMeta] = []

_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}


def check(pipeline: Pipeline, config: ScanConfig) -> list[Finding]:
    advisories = load_advisories(config.advisory_db_path)
    if not advisories:
        return []
    findings: list[Finding] = []
    for job in pipeline.jobs:
        for step in job.steps:
            uses = step.uses
            if uses is None or uses.is_local or uses.name.startswith("docker://"):
                continue
            hit = match(uses.name, uses.version, advisories)
            if hit is None:
                continue
            adv = hit.advisory
            ref = f"@{uses.version}" if uses.version else "(no version)"
            ident = adv.cve or adv.id or "advisory"
            if hit.reason == "moving-tag-poisoned":
                message = (
                    f"Action '{uses.name}' is pinned to the moving tag {ref}, and "
                    f"{ident} re-pointed this action's tags to a malicious commit. "
                    f"That tag may resolve to the compromised code. {adv.summary}"
                )
                confidence = Confidence.MEDIUM
            else:
                message = (
                    f"Action '{uses.name}{ref}' matches {ident} "
                    f"(fixed in {adv.fixed or 'a later release'}). {adv.summary}"
                )
                confidence = Confidence.HIGH
            findings.append(
                Finding(
                    rule_id="R3",
                    kind="known-vulnerable-action",
                    message=message,
                    remediation=(
                        f"Upgrade to {uses.name}@{adv.fixed} or later, pinned to a full "
                        f"commit SHA of a known-good release. Advisory: {adv.url}"
                    ),
                    file_path=pipeline.file_path,
                    line=uses.line,
                    key_path=step.key_path + ".uses",
                    job_name=job.name,
                    step_name=step.name,
                    base_severity=_SEVERITY.get(adv.severity.lower(), Severity.HIGH),
                    confidence=confidence,
                    evidence=f"uses: {uses.raw}",
                    untrusted_reachable=job.reachable_from_untrusted,
                )
            )
    return findings

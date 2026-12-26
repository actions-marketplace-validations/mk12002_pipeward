"""R3 — Known-vulnerable actions.

Flags a ``uses:`` reference whose pinned version matches a published security
advisory or a known supply-chain compromise in Pipeward's offline advisory
snapshot (``pipeward/data/action_advisories.json``, refreshed by
``pipeward update``). This is the one *dynamic* rule: its verdict depends on
data that changes as the threat landscape does, while the detection logic and
wording stay fixed and offline.

A second list, ``malicious_commits.json``, holds the commits attackers planted.
Pinning a commit is good practice, so without that list a pin to the attacker's
own commit would look like the safest line in the file.
"""

from __future__ import annotations

from pipeward.core.advisories import (
    load_advisories,
    load_malicious_commits,
    match_all,
    newest_fix,
)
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
    malicious = load_malicious_commits()
    findings: list[Finding] = []
    for job in pipeline.jobs:
        for step in job.steps:
            uses = step.uses
            if uses is None or uses.is_local or uses.name.startswith("docker://"):
                continue
            commit = (uses.locked_commit or uses.version or "").lower()
            incident = malicious.get(commit)
            if incident is not None:
                ident = f" ({incident.cve})" if incident.cve else ""
                where = "locked" if uses.locked_commit else "pinned"
                findings.append(
                    Finding(
                        rule_id="R3",
                        kind="known-vulnerable-action",
                        message=(
                            f"Action '{uses.name}' is {where} to {commit}, a malicious commit "
                            f"from the {incident.date} compromise of {incident.action}{ident}. "
                            "The pin does not protect this job: it fixes the attacker's code."
                        ),
                        remediation=(
                            "Remove this pin now. If the job has run, treat every secret it could "
                            "read as stolen and replace it. Then pin a commit that the "
                            f"maintainers confirm as clean. Report: {incident.url}"
                        ),
                        file_path=pipeline.file_path,
                        line=uses.line,
                        key_path=step.key_path + ".uses",
                        job_name=job.name,
                        step_name=step.name,
                        base_severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        evidence=f"uses: {uses.raw}",
                        untrusted_reachable=job.reachable_from_untrusted,
                    )
                )
                continue
            hits = match_all(uses.name, uses.version, advisories, uses.comment)
            if not hits:
                continue
            hit = hits[0]
            adv = hit.advisory
            fixed = newest_fix(hits)
            others = [h.advisory.cve or h.advisory.id for h in hits[1:]]
            also = f"Also affected by {', '.join(dict.fromkeys(others))}." if others else ""
            ref = f"@{uses.version}" if uses.version else "(no version)"
            ident = adv.cve or adv.id or "advisory"
            if hit.reason == "moving-tag-poisoned":
                message = (
                    f"Action '{uses.name}' is pinned to the moving tag {ref}, and "
                    f"{ident} re-pointed this action's tags to a malicious commit. "
                    f"That tag may resolve to the compromised code. {adv.summary}"
                )
                confidence = Confidence.MEDIUM
            elif hit.reason == "commit-comment-in-range":
                message = (
                    f"Action '{uses.name}' is pinned to a commit that its comment calls "
                    f"'{uses.comment}', a version covered by {ident} "
                    f"(fixed in {adv.fixed or 'no release yet'}). {adv.summary}"
                )
                confidence = Confidence.MEDIUM
            else:
                message = (
                    f"Action '{uses.name}{ref}' matches {ident} "
                    f"(fixed in {adv.fixed or 'no release yet'}). {adv.summary}"
                )
                confidence = Confidence.HIGH
            findings.append(
                Finding(
                    rule_id="R3",
                    kind="known-vulnerable-action",
                    message=" ".join(
                        part for part in (message.rstrip(".") + ".", adv.exploitation, also) if part
                    ),
                    remediation=(
                        f"Upgrade to {uses.name}@{fixed} or later, pinned to a full "
                        f"commit SHA of a known-good release. Advisory: {adv.url}"
                        if fixed
                        else f"No fixed release is listed: replace or remove {uses.name}. "
                        f"Advisory: {adv.url}"
                    ),
                    file_path=pipeline.file_path,
                    line=uses.line,
                    key_path=step.key_path + ".uses",
                    job_name=job.name,
                    step_name=step.name,
                    base_severity=Severity.CRITICAL
                    if adv.exploited
                    else _SEVERITY.get(adv.severity.lower(), Severity.HIGH),
                    confidence=confidence,
                    evidence=f"uses: {uses.raw}",
                    untrusted_reachable=job.reachable_from_untrusted,
                )
            )
    return findings

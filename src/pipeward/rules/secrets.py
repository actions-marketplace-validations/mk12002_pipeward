"""R5 — Secret exposure.

Three shapes: secrets reachable from untrusted-trigger jobs (the
exfiltration setup, corroborating R1), secrets written to logs or passed on
command lines, and plaintext credential-shaped strings hardcoded in pipeline
files. Detected plaintext values are redacted everywhere — evidence, JSON,
HTML, SARIF — and never printed.
"""

from __future__ import annotations

import re

from pipeward.core.models import (
    Confidence,
    Finding,
    Job,
    Pipeline,
    RuleMeta,
    ScanConfig,
    Severity,
    Step,
)
from pipeward.rules.common import (
    SECRETISH_NAME_RE,
    capped_confidence,
    is_non_secret_key,
    looks_high_entropy,
    redact,
)

RULES = [
    RuleMeta(
        rule_id="R5",
        name="Secret exposure",
        summary=(
            "Secrets reachable from untrusted-trigger jobs, secrets echoed to "
            "logs or passed as command-line arguments, the whole secrets "
            "context exposed (toJSON(secrets)), unredacted structured "
            "secrets, debug logging committed to pipelines, and plaintext "
            "credential-shaped strings hardcoded in pipeline files (redacted "
            "in all output)."
        ),
        fp_note=(
            "High-entropy detection also matches hashes and opaque IDs — such "
            "findings carry LOW confidence and surface without blocking. "
            "Values are always redacted."
        ),
    )
]

GITHUB_SECRET_EXPR_RE = re.compile(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}")
ECHO_RE = re.compile(r"^\s*(echo|printf|print)\b")
_QUOTED_RE = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
# Output piped into another command (not tee) or redirected into a file never
# reaches the job log: `echo "$PW" | docker login --password-stdin` is the
# recommended safe pattern, not an exposure.
_LEAVES_LOG_RE = re.compile(
    r"(?<!\|)\|(?!\|)(?!\s*tee\b)|(?<![0-9&>])>>?(?!>)(?!\s*&)(?!\s*/dev/std)"
)


def _echo_reaches_log(text: str) -> bool:
    if not ECHO_RE.match(text):
        return False
    bare = _QUOTED_RE.sub("''", text)
    first_cmd = re.split(r"&&|;|\|\|", bare, maxsplit=1)[0]
    return not _LEAVES_LOG_RE.search(first_cmd)


SHELL_SECRETISH_VAR_RE = re.compile(
    r"\$\{?([A-Za-z_][A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|CREDENTIAL)[A-Za-z0-9_]*)\}?",
    re.IGNORECASE,
)


def check(pipeline: Pipeline, config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []
    for job in pipeline.jobs:
        if pipeline.platform == "github":
            findings.extend(_github_job(pipeline, job))
        else:
            findings.extend(_shell_echo_job(pipeline, job))
    findings.extend(_plaintext(pipeline))
    findings.extend(_debug_logging(pipeline))
    if pipeline.platform == "github":
        findings.extend(_secrets_context(pipeline))
    return findings


OVERPROVISIONED_RE = re.compile(r"toJSON\(\s*secrets\s*\)|\bsecrets\s*\[", re.IGNORECASE)
UNREDACTED_RE = re.compile(r"fromJSON\(\s*secrets\.[A-Za-z0-9_]+\s*\)", re.IGNORECASE)
DEBUG_KEYS = {
    "CI_DEBUG_TRACE": "GitLab CI_DEBUG_TRACE prints every command and variable, "
    "including masked-variable values in some contexts",
    "CI_DEBUG_SERVICES": "GitLab CI_DEBUG_SERVICES streams service-container logs into the job log",
    "ACTIONS_STEP_DEBUG": "GitHub step debug logging prints expression evaluation details",
    "ACTIONS_RUNNER_DEBUG": "GitHub runner debug logging prints runner internals",
    "system.debug": "Azure system.debug prints variable values and task internals",
}


def _texts(pipeline: Pipeline):
    """(job, step, line, text, where) for every expression-bearing value."""
    for job in pipeline.jobs:
        for step in job.steps:
            for line_no, text in step.run_lines():
                yield job, step, line_no, text, ".run"
            for key, value in list(step.env.items()) + list(step.with_.items()):
                yield job, step, step.line, f"{key}: {value}", ".env/with"
        for key, value in job.env.items():
            yield job, None, job.line, f"{key}: {value}", ".env"


def _secrets_context(pipeline: Pipeline) -> list[Finding]:
    findings: list[Finding] = []
    for job, step, line_no, text, where in _texts(pipeline):
        key_path = (step.key_path if step else job.key_path) + where
        if OVERPROVISIONED_RE.search(text):
            findings.append(
                Finding(
                    rule_id="R5",
                    kind="overprovisioned-secrets",
                    message=(
                        f"Job '{job.name}' materializes the whole secrets context "
                        "(toJSON(secrets) or a dynamic secrets[...] index) — every "
                        "repository and organization secret is handed to this step, "
                        "not just the ones it needs."
                    ),
                    remediation=(
                        "Reference only the specific secrets the step needs "
                        "(${{ secrets.NAME }}), passed through env:."
                    ),
                    file_path=pipeline.file_path,
                    line=line_no,
                    key_path=key_path,
                    job_name=job.name,
                    step_name=step.name if step else None,
                    base_severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    evidence=text.strip()[:200],
                    untrusted_reachable=job.reachable_from_untrusted,
                )
            )
        if UNREDACTED_RE.search(text):
            findings.append(
                Finding(
                    rule_id="R5",
                    kind="unredacted-secrets",
                    message=(
                        f"Job '{job.name}' extracts a field from a structured secret "
                        "with fromJSON(secrets.X). Log masking only knows the whole "
                        "secret value, so the extracted field is printed unmasked if "
                        "it ever reaches the log."
                    ),
                    remediation=(
                        "Store each sensitive field as its own secret, or mask the "
                        'derived value explicitly (echo "::add-mask::$VALUE") before use.'
                    ),
                    file_path=pipeline.file_path,
                    line=line_no,
                    key_path=key_path,
                    job_name=job.name,
                    step_name=step.name if step else None,
                    base_severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    evidence=text.strip()[:200],
                    untrusted_reachable=job.reachable_from_untrusted,
                )
            )
    return findings


def _truthy(value: object) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def _debug_logging(pipeline: Pipeline) -> list[Finding]:
    findings: list[Finding] = []
    scopes: list[tuple[dict, str, int, Job | None]] = [
        (pipeline.env, "variables", pipeline.env_line, None)
    ]
    for job in pipeline.jobs:
        scopes.append((job.env, f"{job.key_path}.variables", job.line, job))
    for env, key_path, line, scope_job in scopes:
        for key, why in DEBUG_KEYS.items():
            match = next((k for k in env if k.lower() == key.lower()), None)
            if match is None or not _truthy(env[match]):
                continue
            findings.append(
                Finding(
                    rule_id="R5",
                    kind="debug-logging",
                    message=(
                        f"{match} is enabled in the committed pipeline definition: "
                        f"{why}. Every run — including MR/PR runs — writes that "
                        "detail to logs readable by anyone who can see job output."
                    ),
                    remediation=(
                        f"Remove {match} from the pipeline file; enable debug "
                        "logging ad hoc for a single manual run when needed."
                    ),
                    file_path=pipeline.file_path,
                    line=line,
                    key_path=f"{key_path}.{match}",
                    job_name=scope_job.name if scope_job else None,
                    base_severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    evidence=f"{match}: {env[match]}",
                    untrusted_reachable=scope_job.reachable_from_untrusted if scope_job else False,
                )
            )
    return findings


def _github_job(pipeline: Pipeline, job: Job) -> list[Finding]:
    findings: list[Finding] = []
    first_secret_use: tuple[Step, int] | None = None

    for step in job.steps:
        for line_no, text in step.run_lines():
            names = GITHUB_SECRET_EXPR_RE.findall(text)
            if not names:
                continue
            if first_secret_use is None:
                first_secret_use = (step, line_no)
            if _echo_reaches_log(text):
                findings.append(
                    Finding(
                        rule_id="R5",
                        kind="secret-echoed",
                        message=(
                            f"Secret(s) {', '.join(sorted(set(names)))} are written "
                            f"to the job log by an echo/print in job '{job.name}'. "
                            "Log masking is best-effort and fails on transformed "
                            "values."
                        ),
                        remediation=(
                            "Never print secret expressions; pass secrets via env: "
                            "to the consuming process and rely on masked, "
                            "non-printed usage."
                        ),
                        file_path=pipeline.file_path,
                        line=line_no,
                        key_path=step.key_path + ".run",
                        job_name=job.name,
                        step_name=step.name,
                        base_severity=Severity.HIGH,
                        confidence=capped_confidence(pipeline, Confidence.HIGH),
                        evidence=text.strip(),
                        untrusted_reachable=job.reachable_from_untrusted,
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="R5",
                        kind="secret-cli-arg",
                        message=(
                            f"Secret(s) {', '.join(sorted(set(names)))} are "
                            f"interpolated into a command line in job '{job.name}' — "
                            "visible in process listings and error output."
                        ),
                        remediation=(
                            "Pass the secret via env: and let the tool read it from "
                            "the environment or a file, not argv."
                        ),
                        file_path=pipeline.file_path,
                        line=line_no,
                        key_path=step.key_path + ".run",
                        job_name=job.name,
                        step_name=step.name,
                        base_severity=Severity.MEDIUM,
                        confidence=capped_confidence(pipeline, Confidence.MEDIUM),
                        evidence=text.strip(),
                        untrusted_reachable=job.reachable_from_untrusted,
                    )
                )
        for value in list(step.env.values()) + list(step.with_.values()):
            if GITHUB_SECRET_EXPR_RE.search(str(value)) and first_secret_use is None:
                first_secret_use = (step, step.line)

    if job.reachable_from_untrusted and first_secret_use is not None:
        step, line_no = first_secret_use
        findings.append(
            Finding(
                rule_id="R5",
                kind="secret-untrusted-context",
                message=(
                    f"Job '{job.name}' uses repository secrets while reachable "
                    f"from an untrusted trigger ({job.untrusted_reason.split(':')[0]}). "
                    "Combined with attacker-influenced execution this is the "
                    "secret-exfiltration setup."
                ),
                remediation=(
                    "Move secret-using work to a workflow that runs only on "
                    "trusted events, or gate it behind environment protection "
                    "rules with required review."
                ),
                file_path=pipeline.file_path,
                line=line_no,
                key_path=step.key_path,
                job_name=job.name,
                step_name=step.name,
                base_severity=Severity.MEDIUM,
                confidence=capped_confidence(pipeline, Confidence.MEDIUM),
                evidence="secrets.* referenced in an untrusted-reachable job",
                untrusted_reachable=True,
            )
        )
    return findings


def _shell_echo_job(pipeline: Pipeline, job: Job) -> list[Finding]:
    """GitLab/Jenkins: echo of credential-looking shell variables."""
    findings: list[Finding] = []
    credential_vars = {k for k, v in pipeline.env.items() if str(v).startswith("credentials(")}
    for step in job.steps:
        for line_no, text in step.run_lines():
            if not _echo_reaches_log(text.strip()):
                continue
            hits = {m.group(1) for m in SHELL_SECRETISH_VAR_RE.finditer(text)}
            hits |= {v for v in credential_vars if re.search(r"\$\{?" + re.escape(v), text)}
            if hits:
                findings.append(
                    Finding(
                        rule_id="R5",
                        kind="secret-echoed",
                        message=(
                            f"Credential-looking variable(s) {', '.join(sorted(hits))} "
                            f"are echoed to the job log in '{job.name}'. CI log "
                            "masking is best-effort and often bypassed by "
                            "transformation."
                        ),
                        remediation=(
                            "Do not print credential variables; pass them directly "
                            "to the consuming tool via the environment."
                        ),
                        file_path=pipeline.file_path,
                        line=line_no,
                        key_path=step.key_path,
                        job_name=job.name,
                        step_name=step.name,
                        base_severity=Severity.HIGH,
                        confidence=capped_confidence(pipeline, Confidence.MEDIUM),
                        evidence=text.strip(),
                        untrusted_reachable=job.reachable_from_untrusted,
                    )
                )
    return findings


def _plaintext(pipeline: Pipeline) -> list[Finding]:
    """Hardcoded credential-shaped values in env/variables/with blocks."""
    findings: list[Finding] = []

    def scan_mapping(mapping, key_path: str, job: Job | None, line: int) -> None:
        for key, value in mapping.items():
            sval = str(value)
            secretish = bool(SECRETISH_NAME_RE.search(str(key)))
            # A secret-ish key name always scans; otherwise skip structurally
            # non-secret keys (names, URLs, image platforms, refs…).
            if not secretish and is_non_secret_key(str(key)):
                continue
            if not looks_high_entropy(sval):
                continue
            findings.append(
                Finding(
                    rule_id="R5",
                    kind="plaintext-secret",
                    message=(
                        f"Variable '{key}' holds a high-entropy value hardcoded in "
                        "the pipeline file"
                        + (
                            " and its name suggests a credential."
                            if secretish
                            else "; it may be a hash or opaque ID (low confidence)."
                        )
                        + " Anyone with read access to the repository can read it."
                    ),
                    remediation=(
                        "Store the value in the CI system's secret store and "
                        "reference it; rotate the credential if it was real."
                    ),
                    file_path=pipeline.file_path,
                    line=line,
                    key_path=f"{key_path}.{key}",
                    job_name=job.name if job else None,
                    base_severity=Severity.MEDIUM,
                    confidence=capped_confidence(
                        pipeline, Confidence.MEDIUM if secretish else Confidence.LOW
                    ),
                    evidence=redact(str(key), sval),
                    untrusted_reachable=job.reachable_from_untrusted if job else False,
                )
            )

    scan_mapping(pipeline.env, "env", None, 1)
    for job in pipeline.jobs:
        scan_mapping(job.env, f"{job.key_path}.env", job, job.line)
        for step in job.steps:
            scan_mapping(step.env, f"{step.key_path}.env", job, step.line)
            scan_mapping(step.with_, f"{step.key_path}.with", job, step.line)
    return findings

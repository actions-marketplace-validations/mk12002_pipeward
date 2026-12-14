"""Per-check catalog: every finding ``kind`` with its rule, standards mapping
and a short explanation. Drives ``portcullis explain``, ``rules list
--checks``, the SARIF rule metadata and the generated rules reference.

Mappings: OWASP Top 10 CI/CD Security Risks (CICD-SEC-1…10) and CWE.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckInfo:
    kind: str
    rule_id: str
    title: str
    platforms: str  # human list
    owasp: str
    cwe: str
    explanation: str
    autofix: str = ""  # "safe" | "unsafe" | ""


_C = CheckInfo

CHECKS: tuple[CheckInfo, ...] = (
    # R0
    _C(
        "parse-error",
        "R0",
        "Unparseable pipeline file",
        "all",
        "CICD-SEC-7",
        "CWE-20",
        "The file could not be parsed. A malformed pipeline may silently not run and is invisible to analysis.",
    ),
    # R1
    _C(
        "pwn-request",
        "R1",
        "Privileged workflow checks out PR-head code",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-4",
        "CWE-829",
        "A pull_request_target / workflow_run / issue_comment job checks out attacker-controlled "
        "PR code (actions/checkout ref, fork repository, or manual git/gh fetch) while secrets and "
        "a privileged token are available. Confidence drops when a fork/maintainer guard is present "
        "or when actions/checkout's 2026 fork protection would block it at run time.",
    ),
    _C(
        "unsafe-checkout-opt-in",
        "R1",
        "allow-unsafe-pr-checkout: true",
        "GitHub",
        "CICD-SEC-4",
        "CWE-829",
        "Explicitly disables actions/checkout's protection against checking out fork code in "
        "privileged workflows.",
    ),
    _C(
        "dangerous-trigger",
        "R1",
        "Privileged trigger on attacker-controllable events",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-4",
        "CWE-862",
        "pull_request_target, workflow_run, issue_comment and similar events run with secrets on "
        "events outsiders can cause. Reported only when no pwn-request was found in the file.",
    ),
    _C(
        "artifact-poisoning",
        "R1",
        "Artifact download in a workflow_run workflow",
        "GitHub",
        "CICD-SEC-9",
        "CWE-494",
        "Artifacts produced by the triggering (possibly fork) run are attacker-controlled; "
        "extracting or executing them in the privileged workflow_run context is artifact poisoning.",
    ),
    _C(
        "credential-persistence",
        "R1",
        "Checkout persists the job token to disk",
        "GitHub",
        "CICD-SEC-6",
        "CWE-522",
        "actions/checkout writes the token into .git/config unless persist-credentials: false; "
        "later steps and checked-out tooling can read it.",
        "safe",
    ),
    _C(
        "self-hosted-pr",
        "R1",
        "Self-hosted runner/agent reachable from PRs",
        "GitHub, Azure",
        "CICD-SEC-7",
        "CWE-668",
        "Outside code running on persistent infrastructure can poison caches and tools used by "
        "later trusted jobs.",
    ),
    _C(
        "mr-untrusted-context",
        "R1",
        "MR pipeline with credential variables",
        "GitLab",
        "CICD-SEC-4",
        "CWE-200",
        "A merge-request-triggered job runs in a pipeline that defines credential-looking variables.",
    ),
    _C(
        "pr-context-credentials",
        "R1",
        "Credentials bound in a change-request build",
        "Jenkins",
        "CICD-SEC-4",
        "CWE-200",
        "A Jenkinsfile binds credentials while processing change-request (CHANGE_*) context.",
    ),
    # R2
    _C(
        "expression-injection",
        "R2",
        "Untrusted context interpolated into a shell",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-4",
        "CWE-78",
        "${{ github.event.* }} attacker-controllable values are substituted into run: script text "
        "before the shell parses it.",
        "safe",
    ),
    _C(
        "indirect-injection",
        "R2",
        "Untrusted data reaches a shell through an intermediate value",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-4",
        "CWE-78",
        "Taint followed through $GITHUB_OUTPUT step outputs, $GITHUB_ENV, env:, job outputs → "
        "needs.*.outputs, known actions that emit attacker text (changed-files, branch names) and "
        "reusable-workflow / composite-action inputs.",
    ),
    _C(
        "input-injection",
        "R2",
        "Composite/reusable input interpolated into a shell",
        "GitHub",
        "CICD-SEC-4",
        "CWE-78",
        "A composite action or reusable workflow pastes ${{ inputs.x }} into script text. LOW "
        "confidence until a caller in the scanned tree passes untrusted data (then it becomes "
        "indirect-injection).",
    ),
    _C(
        "env-injection",
        "R2",
        "Untrusted context written to $GITHUB_ENV/OUTPUT/PATH",
        "GitHub",
        "CICD-SEC-4",
        "CWE-74",
        "Multi-line attacker input can define arbitrary environment variables or PATH entries for "
        "every later step.",
    ),
    _C(
        "script-injection",
        "R2",
        "Untrusted context in a github-script body",
        "GitHub",
        "CICD-SEC-4",
        "CWE-94",
        "The value is pasted into JavaScript source before evaluation.",
    ),
    _C(
        "variable-injection",
        "R2",
        "MR-author variable expanded unquoted",
        "GitLab",
        "CICD-SEC-4",
        "CWE-78",
        "CI_MERGE_REQUEST_TITLE, branch names and commit messages expanded without quotes allow "
        "word splitting and option injection.",
    ),
    _C(
        "groovy-interpolation",
        "R2",
        "Change-request value Groovy-interpolated into sh",
        "Jenkins",
        "CICD-SEC-4",
        "CWE-78",
        "A double-quoted Groovy string substitutes CHANGE_*/params values into the command before "
        "the shell runs.",
    ),
    _C(
        "macro-injection",
        "R2",
        "Azure predefined variable macro-expanded into a script",
        "Azure",
        "CICD-SEC-4",
        "CWE-78",
        "$(Build.SourceBranch), $(Build.SourceVersionMessage) and similar are substituted into "
        "inline scripts before they run.",
    ),
    # R3
    _C(
        "unpinned-third-party",
        "R3",
        "Third-party action on a mutable ref",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-3",
        "CWE-829",
        "A tag or branch can be moved to malicious code (tj-actions, 2025).",
    ),
    _C(
        "unpinned-first-party",
        "R3",
        "First-party action on a mutable ref",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-3",
        "CWE-829",
        "Lower urgency than third-party, not zero.",
    ),
    _C(
        "image-mutable-latest",
        "R3",
        "Container image untagged or :latest",
        "all",
        "CICD-SEC-3",
        "CWE-829",
        "Fully mutable supply-chain input to the job.",
    ),
    _C(
        "image-pinned-tag",
        "R3",
        "Container image pinned by tag, not digest",
        "all",
        "CICD-SEC-3",
        "CWE-829",
        "Tags are mutable; digests are not.",
    ),
    _C(
        "include-remote",
        "R3",
        "Pipeline config included from a remote URL",
        "GitLab",
        "CICD-SEC-3",
        "CWE-829",
        "Whoever controls the URL controls every job definition.",
    ),
    _C(
        "include-unpinned",
        "R3",
        "Project include / CI component on a moving ref",
        "GitLab",
        "CICD-SEC-3",
        "CWE-829",
        "include: project without a SHA ref, or a component at ~latest/branch.",
    ),
    _C(
        "unpinned-library",
        "R3",
        "Jenkins shared library on a branch/default version",
        "Jenkins",
        "CICD-SEC-3",
        "CWE-829",
        "Library code runs in every pipeline that loads it.",
    ),
    _C(
        "unpinned-repository-resource",
        "R3",
        "Azure repository resource on a branch",
        "Azure",
        "CICD-SEC-3",
        "CWE-829",
        "Templates taken from a branch change whenever it moves.",
    ),
    # R4
    _C(
        "missing-permissions",
        "R4",
        "No explicit token permissions",
        "GitHub",
        "CICD-SEC-5",
        "CWE-250",
        "The token falls back to the repository default, often broad write.",
        "unsafe",
    ),
    _C(
        "write-all",
        "R4",
        "permissions: write-all",
        "GitHub",
        "CICD-SEC-5",
        "CWE-250",
        "Every scope granted to the token.",
    ),
    _C(
        "broad-write",
        "R4",
        "Write on three or more scopes",
        "GitHub",
        "CICD-SEC-5",
        "CWE-250",
        "Wider than most jobs need.",
    ),
    _C(
        "oidc-untrusted",
        "R4",
        "id-token: write reachable from untrusted triggers",
        "GitHub",
        "CICD-SEC-2",
        "CWE-269",
        "Code execution in the job becomes cloud access or registry trusted publishing.",
    ),
    _C(
        "secrets-inherit",
        "R4",
        "secrets: inherit into a reusable workflow",
        "GitHub",
        "CICD-SEC-6",
        "CWE-200",
        "Every secret is forwarded to the called workflow.",
    ),
    # R5
    _C(
        "secret-echoed",
        "R5",
        "Secret written to the job log",
        "all",
        "CICD-SEC-6",
        "CWE-532",
        "Log masking is best-effort and fails on transformed values.",
    ),
    _C(
        "secret-cli-arg",
        "R5",
        "Secret passed on a command line",
        "GitHub",
        "CICD-SEC-6",
        "CWE-214",
        "Visible in process listings and error output.",
    ),
    _C(
        "secret-untrusted-context",
        "R5",
        "Secrets used in an untrusted-reachable job",
        "GitHub",
        "CICD-SEC-6",
        "CWE-200",
        "The exfiltration setup when combined with attacker execution.",
    ),
    _C(
        "overprovisioned-secrets",
        "R5",
        "Whole secrets context exposed",
        "GitHub",
        "CICD-SEC-6",
        "CWE-200",
        "toJSON(secrets) or secrets[...] hands every secret to one step.",
    ),
    _C(
        "unredacted-secrets",
        "R5",
        "Field extracted from a structured secret",
        "GitHub",
        "CICD-SEC-6",
        "CWE-532",
        "fromJSON(secrets.X).field is not known to log masking.",
    ),
    _C(
        "debug-logging",
        "R5",
        "Debug logging committed to the pipeline",
        "all",
        "CICD-SEC-10",
        "CWE-532",
        "CI_DEBUG_TRACE / ACTIONS_STEP_DEBUG / system.debug print sensitive detail on every run.",
    ),
    _C(
        "plaintext-secret",
        "R5",
        "Credential-shaped value hardcoded",
        "all",
        "CICD-SEC-6",
        "CWE-798",
        "Values are always redacted in output; LOW confidence when only entropy suggests a secret.",
    ),
    # R6
    _C(
        "curl-pipe-shell",
        "R6",
        "Remote script piped into an interpreter",
        "all",
        "CICD-SEC-9",
        "CWE-494",
        "Executes whatever the remote host serves, unverified.",
    ),
    _C(
        "unverified-download",
        "R6",
        "Download without checksum verification",
        "all",
        "CICD-SEC-9",
        "CWE-494",
        "LOW confidence: verification may happen elsewhere.",
    ),
    _C(
        "cache-poisoning",
        "R6",
        "Cache restored in a release/publish job",
        "GitHub",
        "CICD-SEC-9",
        "CWE-345",
        "A poisoned branch cache flows into what gets shipped (Ultralytics 2024, TanStack 2026).",
    ),
    _C(
        "unsecure-commands",
        "R6",
        "ACTIONS_ALLOW_UNSECURE_COMMANDS enabled",
        "GitHub",
        "CICD-SEC-7",
        "CWE-77",
        "Re-enables set-env/add-path workflow commands.",
    ),
    # R7
    _C(
        "unsound-condition",
        "R7",
        "if: condition that is always true",
        "GitHub",
        "CICD-SEC-1",
        "CWE-571",
        "Block scalars and text outside a single ${{ }} make if: a non-empty string.",
    ),
    _C(
        "spoofable-bot-check",
        "R7",
        "Gate trusts github.actor == '<bot>[bot]'",
        "GitHub",
        "CICD-SEC-1",
        "CWE-290",
        "The actor is whoever caused the latest event, not the author.",
    ),
    _C(
        "unsound-contains",
        "R7",
        "contains() on a string literal",
        "GitHub",
        "CICD-SEC-1",
        "CWE-697",
        "A substring test: any substring of the literal passes.",
    ),
)

BY_KIND: dict[str, CheckInfo] = {c.kind: c for c in CHECKS}


def checks_for(rule_id: str) -> list[CheckInfo]:
    return [c for c in CHECKS if c.rule_id == rule_id]

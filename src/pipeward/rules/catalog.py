"""Per-check catalog: every finding ``kind`` with its rule, standards mapping
and a short explanation. Drives ``pipeward explain``, ``rules list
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
        "actions/checkout leaves the token on disk unless persist-credentials: false: in "
        ".git/config, or in a separate file under $RUNNER_TEMP since version 6. Later steps and "
        "checked-out tooling can read it.",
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
        "known-vulnerable-action",
        "R3",
        "Action version with a published advisory or known compromise",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-3",
        "CWE-1104",
        "The pinned version of this action matches a GitHub security advisory or "
        "a known supply-chain compromise in Pipeward's offline snapshot, or it is a "
        "commit that attackers planted. Unlike "
        "every other check, this one depends on data that is refreshed with "
        "`pipeward update`, so it tracks the threat landscape over time.",
    ),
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
    # R8
    _C(
        "agent-prompt-injection",
        "R8",
        "Outsider text reaches an AI agent",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-4",
        "CWE-1427",
        "Issue, comment or pull request text gets into Claude Code, Gemini CLI, Codex or another "
        "agent that has tools: through the prompt, the environment, or because the agent is told "
        "to read the thread. Hidden instructions in that text can redirect the agent. Agents that "
        "refuse users without write access are not reported for reading their thread.",
    ),
    _C(
        "agent-open-trigger",
        "R8",
        "Anyone can start a powerful AI agent",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-1",
        "CWE-862",
        "An event outsiders cause starts an agent that may run any shell command, with the "
        "repository's secrets and token, and nothing checks who caused it.",
    ),
    _C(
        "agent-output-injection",
        "R8",
        "A later step runs or trusts an AI agent's output",
        "GitHub, Forgejo, Gitea",
        "CICD-SEC-4",
        "CWE-1426",
        "Text an agent wrote after reading outsider text is expanded into a script, passed to a "
        "command that changes the repository, or decides whether something is merged or released.",
    ),
)

BY_KIND: dict[str, CheckInfo] = {c.kind: c for c in CHECKS}


def checks_for(rule_id: str) -> list[CheckInfo]:
    return [c for c in CHECKS if c.rule_id == rule_id]


def references(check: CheckInfo) -> list[str]:
    """Authoritative source URLs for a check: the OWASP CI/CD Top 10 project
    (home, which lists every risk) and the CWE definition for the check's CWE
    id. Both are maintained by OWASP and MITRE, so they stay current without
    per-check upkeep."""
    urls: list[str] = []
    owasp = check.owasp.strip()
    if owasp.upper().startswith("CICD-SEC-"):
        # The project home lists all ten risks; per-risk pages use title slugs
        # that are not derivable from the id, so linking the home avoids dead
        # links. The exact risk id is shown on the `standards:` line.
        urls.append("https://owasp.org/www-project-top-10-ci-cd-security-risks/")
    cwe = check.cwe.strip()
    if cwe.upper().startswith("CWE-"):
        num = cwe.split("-", 1)[1]
        if num.isdigit():
            urls.append(f"https://cwe.mitre.org/data/definitions/{num}.html")
    return urls


# How to fix each check, in one line. Printed by ``pipeward explain``; the
# finding itself carries a remediation tailored to the exact location.
FIXES: dict[str, str] = {
    "parse-error": "Fix the syntax error so the file parses (run it through the platform's own linter).",
    "pwn-request": (
        "Build and test PR code under the unprivileged pull_request event and pass results as "
        "data; never check out or run PR-head code in a job that has secrets or a write token."
    ),
    "unsafe-checkout-opt-in": "Remove allow-unsafe-pr-checkout: true and split the workflow instead.",
    "dangerous-trigger": (
        "Prefer pull_request; if a privileged trigger is required, never touch PR code, set "
        "minimal permissions and configure the repository's pull_request_target event policy."
    ),
    "artifact-poisoning": (
        "Treat downloaded artifacts as untrusted data: extract them outside the workspace "
        "(runner.temp), validate them, and never execute or source their contents."
    ),
    "credential-persistence": "Set persist-credentials: false on actions/checkout (pipeward fix does this).",
    "self-hosted-pr": "Run untrusted change requests on ephemeral hosted runners/agents, never on persistent self-hosted ones.",
    "mr-untrusted-context": "Mark credential variables as protected so merge-request pipelines from forks never receive them.",
    "pr-context-credentials": "Bind credentials only in builds of trusted branches, not in change-request builds.",
    "expression-injection": (
        'Pass the value through env: and use it as a quoted shell variable ("$TITLE"); '
        "pipeward fix does this."
    ),
    "indirect-injection": "Pass the intermediate value through env: and quote it; never interpolate it into script text.",
    "input-injection": "Read the input through env: as a quoted shell variable instead of ${{ inputs.* }} in run:.",
    "env-injection": "Validate or strip newlines from untrusted values before writing them to $GITHUB_ENV, $GITHUB_OUTPUT or $GITHUB_PATH.",
    "script-injection": "Read untrusted values via process.env or context objects inside github-script, not ${{ }} in the script body.",
    "variable-injection": 'Quote MR-author variables ("$CI_MERGE_REQUEST_TITLE") and never eval them.',
    "groovy-interpolation": "Use single-quoted sh strings and let the shell expand the variable (sh 'echo \"$CHANGE_TITLE\"').",
    "macro-injection": "Map the variable into env: and reference it as a quoted shell variable instead of $(Build.*) macro syntax.",
    "agent-prompt-injection": "Do not let strangers start the agent, or give it read-only permissions, no shell and no secrets beyond the model key.",
    "agent-open-trigger": "Start the agent only for people with write access, and list the exact commands it needs.",
    "agent-output-injection": "Compare the agent's answer with a fixed list before using it; never run it or let it approve, merge or release.",
    "known-vulnerable-action": "Upgrade to the fixed version from the advisory and pin it to a known-good commit SHA; run `pipeward update` to refresh the advisory data.",
    "unpinned-third-party": "Pin the action to a full 40-character commit SHA with a version comment.",
    "unpinned-first-party": "Pin the action to a full commit SHA (Dependabot or Renovate keeps SHA pins current).",
    "image-mutable-latest": "Pin the image by digest (image@sha256:...), or at least to an explicit version tag.",
    "image-pinned-tag": "Pin the image by digest (image@sha256:...) so the tag cannot be moved under you.",
    "include-remote": "Vendor the remote config into the repository or include it from a project pinned to a commit.",
    "include-unpinned": "Pin the project include or CI component to a commit SHA or immutable tag.",
    "unpinned-library": "Load the shared library at a fixed version: @Library('lib@<commit-or-tag>').",
    "unpinned-repository-resource": "Pin the repository resource with ref: refs/tags/<tag> or a commit.",
    "missing-permissions": "Add a top-level permissions: block, e.g. contents: read, and grant more per job (pipeward fix --unsafe).",
    "write-all": "Replace write-all with only the scopes the job needs.",
    "broad-write": "Grant write scopes per job, only where needed, instead of workflow-wide.",
    "oidc-untrusted": "Grant id-token: write only in jobs that untrusted events cannot reach, and restrict the cloud trust policy to trusted refs.",
    "secrets-inherit": "Pass only the secrets the called workflow needs, by name, instead of secrets: inherit.",
    "secret-echoed": "Don't print secrets; pass them through env: to the command that needs them.",
    "secret-cli-arg": "Pass the secret through an environment variable or stdin (--password-stdin), not a command-line argument.",
    "secret-untrusted-context": "Move secret-using steps to a workflow that untrusted events cannot trigger, or gate them behind a protected environment.",
    "overprovisioned-secrets": "Reference individual secrets by name instead of toJSON(secrets) or the whole secrets context.",
    "unredacted-secrets": "Store each value as its own secret; a field extracted from a JSON secret is not masked in logs.",
    "debug-logging": "Remove CI_DEBUG_TRACE, ACTIONS_STEP_DEBUG, ACTIONS_RUNNER_DEBUG or system.debug from the committed pipeline; enable debug per run instead.",
    "plaintext-secret": "Remove the value from the file, rotate it, and load it from the CI system's secret store.",
    "curl-pipe-shell": "Download to a file, verify its checksum or signature, then run it.",
    "unverified-download": "Verify the download's checksum or signature before using it.",
    "cache-poisoning": "Don't restore caches in release or publish jobs (cache-mode: none switches them off); build from a clean state.",
    "unsecure-commands": "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use $GITHUB_ENV / $GITHUB_PATH files.",
    "unsound-condition": "Wrap the whole condition in a single ${{ }} (or none) on one line, without a block scalar.",
    "spoofable-bot-check": "Check github.event.pull_request.user.login (the author), not github.actor.",
    "unsound-contains": 'Compare with == or use contains() on an array: contains(fromJSON(\'["a","b"]\'), x).',
}

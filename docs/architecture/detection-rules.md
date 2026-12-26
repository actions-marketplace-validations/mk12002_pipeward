# Detection Rules

Pipeward ships eight rule families (R1–R8) plus a synthetic R0 for
unparseable files, 48 checks in total. Every rule is written once against the
normalized pipeline model, so it applies to every platform that can express
the construct.

Each finding carries a stable **check kind** (the SARIF `ruleId`) and its
family (`R1`…`R8`). Both work everywhere a rule is named: `--disable`,
`disable:` in `.pipeward.yml`, and inline `# pipeward: ignore[...]`
comments.

```bash
pipeward rules list --checks           # the live catalog
pipeward explain pwn-request           # one check: why, OWASP/CWE, fix, autofix
```

Platform keys used below: **GH** GitHub Actions (also Forgejo/Gitea Actions),
**GL** GitLab CI, **JK** Jenkins, **AZ** Azure Pipelines.

## R0 — Unparseable pipeline file

| kind | platforms | detects |
|---|---|---|
| `parse-error` | all | A pipeline file that could not be parsed. It becomes a LOW finding, not a crash: a malformed workflow may silently not run and hides from analysis. |

## R1 — Dangerous triggers

Privileged workflows that process attacker-controllable input.

| kind | platforms | detects |
|---|---|---|
| `pwn-request` | GH | `pull_request_target` / `workflow_run` / `issue_comment` with a checkout of PR-head code: `actions/checkout` with a head ref or head repository, `gh pr checkout`, `git fetch …refs/pull/…`, `merge_commit_sha`, a source archive fetched with `curl`, `wget` or `gh api`, or a ref taken from a step output. |
| `unsafe-checkout-opt-in` | GH | `allow-unsafe-pr-checkout: true`, which turns off the fork-checkout protection that `actions/checkout` has had since v7.0.0 (backported to v6.1.0, v5.1.0, v4.4.0, v3.7.0, v2.8.0). |
| `dangerous-trigger` | GH | A privileged untrusted trigger with no detected checkout. Since 2 Dec 2026 `pull_request_target` also needs an event policy in public repositories. |
| `artifact-poisoning` | GH | Under `workflow_run`, artifacts downloaded **from another run**: `actions/download-artifact` with `run-id`, third-party downloaders, `gh run download`, github-script artifact APIs. Same-run downloads are not flagged. |
| `credential-persistence` | GH | A checkout without `persist-credentials: false` in a PR-reachable job. |
| `self-hosted-pr` | GH, AZ | A self-hosted runner or agent pool reachable from PR events. |
| `mr-untrusted-context` | GL | An MR pipeline job together with credential-looking variables. |
| `pr-context-credentials` | JK | `credentials()` bound in a change-request (`CHANGE_*`) build. |

**Mitigations Pipeward recognizes.** A job `if:` filter such as
`github.event_name == 'push'` removes events from that job. Guards lower
confidence and remove trigger escalation when they sit in a top-level `&&`
conjunct (never inside an `||`). The recognized guards are:

- a fork check (`head.repo.full_name == github.repository`, `!…head_repository.fork`);
- an `author_association` maintainer gate;
- a non-bot `github.actor ==` gate.

Guards and filters propagate through `needs:` unless the dependent job uses
`always()`, `failure()` or `cancelled()`. A protected `actions/checkout` pin
(see `unsafe-checkout-opt-in`) caps `pwn-request` confidence at MEDIUM.

*FP note:* `pull_request_target` is legitimate for labeling and triage that
never touches PR code. Reachability to a checkout is what escalates it.

## R2 — Injection

Attacker-controllable data reaching a shell or script interpreter.

| kind | platforms | detects |
|---|---|---|
| `expression-injection` | GH | An untrusted `${{ }}` context (PR title/body, branch name, comment, commit message, `workflow_run.display_title`, …) interpolated directly into `run:`. |
| `indirect-injection` | GH | Untrusted data reaching a shell **through an intermediate value**, tracked by taint propagation across `env:`, `$GITHUB_ENV`/`$GITHUB_OUTPUT` writes, step outputs, `needs.*.outputs`, known tainted action outputs (e.g. `tj-actions/changed-files`), and inputs of local reusable workflows and composite actions. |
| `input-injection` | GH | A composite-action or reusable-workflow input interpolated into a shell when no caller in the repository confirms it is untrusted. LOW confidence, to surface for review. |
| `env-injection` | GH | An untrusted value written to `$GITHUB_ENV`, `$GITHUB_OUTPUT` or `$GITHUB_PATH`. |
| `script-injection` | GH | An untrusted context in an `actions/github-script` body. |
| `variable-injection` | GL | An MR-author variable (`CI_MERGE_REQUEST_TITLE`, source branch, `CI_COMMIT_TITLE`, …) expanded unquoted in `script:`, or in a line that is parsed twice (`eval`, `sh -c`), where quotes do not help. |
| `groovy-interpolation` | JK | A double-quoted `sh` step interpolating `CHANGE_*` or `params.*`. |
| `macro-injection` | AZ | An attacker-influenced predefined variable (`Build.SourceVersionMessage`, `System.PullRequest.SourceBranch`, …) macro-expanded as `$(X)` or `variables['X']` into a script. |

*FP note:* interpolating trusted context (`github.sha`, `matrix.*`) is safe.
The fix is to route the value through `env:` and quote it;
`pipeward fix --write` does this automatically for `expression-injection`.

## R3 — Supply-chain pinning

An action counts as pinned when it names a full commit SHA, or when GitHub's
lockfile `.github/workflows/actions.lock` (made by `gh actions-lock`) records a
commit for it in that workflow. Reusable workflow calls and container images are
not covered by the lockfile, so they are still reported. `uses: $/...` and
`uses: ./...` point into the same repository and need no pin.

| kind | platforms | detects |
|---|---|---|
| `known-vulnerable-action` | GH | A `uses:` action whose pinned version matches a published GitHub security advisory or a known supply-chain compromise in the offline snapshot (severity follows the advisory). A pin to a commit that attackers planted is CRITICAL, whatever its comment says. For any other pinned commit, the version in the trailing comment is checked. The one data-driven check: refresh it with `pipeward update`. |
| `unpinned-third-party` | GH | A third-party action on a mutable tag or branch (HIGH). |
| `unpinned-first-party` | GH | A first-party action (`actions/*`, `github/*`, or `--trusted-actions`) on a mutable ref (MEDIUM, hygiene). |
| `image-mutable-latest` | all | A container image that is untagged or `:latest` (MEDIUM, hygiene). |
| `image-pinned-tag` | all | A container image pinned by tag, not by digest (LOW, hygiene). |
| `include-remote` | GL | `include: remote:`, which pulls pipeline config from a URL that anyone controlling it can change (HIGH). |
| `include-unpinned` | GL | `include: project:` without a SHA ref, or a CI/CD `component:` on a non-exact version. |
| `unpinned-library` | JK | `@Library` / `library` with no version, a branch, or another non-release ref. |
| `unpinned-repository-resource` | AZ | `resources.repositories` with no `ref` or a `refs/heads/*` ref; templates from it run in this pipeline. |

*FP note:* SHA pinning has an update-burden tradeoff, so pair it with a
dependency bot. `--trusted-actions PREFIX` reclassifies your organization's
actions as first-party.

`known-vulnerable-action` is the only check whose verdict changes over time
rather than with the code: it reads a snapshot of the [GitHub Advisory
Database](https://github.com/advisories?query=type%3Areviewed+ecosystem%3Aactions)
that ships with each release and is refreshed on demand with `pipeward update`.
A scan never goes online; only `update` does. A moving tag (e.g. `@v1`) on an
action whose tags were re-pointed during an incident is flagged because it may
resolve to the malicious commit — pinning a known-good commit SHA clears it.
A short tag such as `v4` normally moves to the newest 4.x release, so it is
flagged only when no 4.x release has the fix. A short comment behind a pinned
commit (`# v4`) is judged the same way.

**Malicious commits.** Pinning protects you from a tag that moves later. It does
not help if you pinned while the tag pointed at the attacker's commit: that pin
keeps the malicious code. `src/pipeward/data/malicious_commits.json` lists 192 such
commits from incidents in 2025 and 2026 (tj-actions, reviewdog, Trivy, KICS,
Xygeni, actions-cool, codfish), each with its source. A commit is matched under any
action name, because GitHub also serves it through forks, and also when
`actions.lock` records it. The list holds published incidents only, so no finding
does not prove that a commit is clean.

## R4 — Token permissions

| kind | platforms | detects |
|---|---|---|
| `missing-permissions` | GH | No explicit `permissions:`. Skipped for reusable workflows that are only `workflow_call`, since their caller decides. |
| `write-all` | GH | `permissions: write-all`. |
| `broad-write` | GH | Write access on three or more scopes. |
| `oidc-untrusted` | GH | `id-token: write` in a job reachable from untrusted triggers (HIGH). An OIDC token mints cloud credentials. |
| `secrets-inherit` | GH | `secrets: inherit` into a reusable workflow. |

*FP note:* some jobs legitimately need `contents: write`. Scope it to that job.

## R5 — Secret exposure

| kind | platforms | detects |
|---|---|---|
| `secret-echoed` | all | A secret written to the job log. |
| `secret-cli-arg` | GH | A secret passed as a command-line argument (visible in process listings). |
| `secret-untrusted-context` | GH | Secrets referenced in an untrusted-reachable job. |
| `overprovisioned-secrets` | GH | The whole secrets context exposed (`toJSON(secrets)`, `secrets[...]`). |
| `unredacted-secrets` | GH | A field extracted from a structured (JSON) secret. The extracted value is not masked. |
| `debug-logging` | all | Debug logging committed to the pipeline (`ACTIONS_STEP_DEBUG`, `ACTIONS_RUNNER_DEBUG`, `CI_DEBUG_TRACE`, `CI_DEBUG_SERVICES`, `system.debug`). |
| `plaintext-secret` | all | A credential-shaped hardcoded value. The value is **always redacted** in output. |

*FP note:* entropy detection also matches hashes and IDs. Those are LOW
confidence, and a denylist of non-secret keys (`name`, `platforms`, URLs, refs)
removes common false positives.

## R6 — Step integrity

| kind | platforms | detects |
|---|---|---|
| `curl-pipe-shell` | all | `curl … \| bash` and similar. HIGH over plaintext HTTP. |
| `unverified-download` | all | A download with no visible checksum verification (LOW). |
| `cache-poisoning` | GH | A job that publishes (package upload, release, registry push) and also restores a cache (`actions/cache`, `setup-*` with `cache:`). A poisoned cache can backdoor the release. Since June 2026 GitHub gives low-trust events a read-only cache, unless the workflow sets `cache-mode: write`. A job with `cache-mode: none` or `write-only` restores nothing and is not reported. |
| `unsecure-commands` | GH | `ACTIONS_ALLOW_UNSECURE_COMMANDS` enabled. |

*FP note:* these patterns are common in legitimate setup scripts. The fix is
checksum verification, not removal.

## R7 — Unsound conditions

Security gates that do not do what they look like.

| kind | platforms | detects |
|---|---|---|
| `unsound-condition` | GH | An `if:` that is always true, for example text around `${{ }}` in a block scalar (`if: \|` + `${{ … }}`), which makes the whole value a non-empty string. HIGH when the condition looks like a security gate. |
| `spoofable-bot-check` | GH | A gate that trusts `github.actor == 'name[bot]'`. The actor is whoever triggered the latest event, not the PR author, so an attacker can make a bot the actor. |
| `unsound-contains` | GH | `contains('literal string', github.…)`, which does substring matching on a string instead of membership in a list. MEDIUM when the value is attacker-controlled. |

## R8 — AI agents

An agent reads its prompt and everything it is told to look at, and follows
instructions it finds there. So text that is harmless data for a script is an
instruction for an agent.

| kind | platforms | detects |
|---|---|---|
| `agent-prompt-injection` | GH | Text an outsider controls gets into an agent that has tools. HIGH when the agent may run any command, MEDIUM when its tools are limited, LOW in a read-only sandbox or when no outsider can start it. |
| `agent-open-trigger` | GH | An outsider's event starts an agent that may run any shell command, and nothing checks who caused it. |
| `agent-output-injection` | GH | What an agent wrote after reading outsider text is expanded into a script (HIGH), passed to a command that changes the repository, or decides whether a merge or release step runs (MEDIUM). |

**Agents it knows.** The actions `claude-code-action` (and its base action),
`run-gemini-cli`, `gemini-cli-action`, `qwen-code-action`, `codex-action`,
`ai-inference`, `copilot-cli`, `augment-agent` and `oz-agent-action`, and the
commands `claude -p`, `gemini -p`, `codex exec`, `copilot -p`, `cursor-agent -p`
and `opencode run` in a script.

**Ways in.** An expression in the prompt; a variable the prompt names; a file
into which an earlier step saved the issue; a prompt or tool list that has the
agent fetch the issue; and the whole thread, when the action opens itself to
everybody (`allowed_non_write_users: '*'`).

**What makes an agent powerful.** `Bash` without a command, or with one as wide
as `gh:*`; `--dangerously-skip-permissions`, `--yolo`, `danger-full-access` and
similar; and actions that approve every tool unless `coreTools` limits them.

**What keeps it silent.** `claude-code-action` and `codex-action` refuse people
without write access by default, so the usual `@claude` setup is not reported.
Text a maintainer has to hand over is LOW. A plain model call without tools is
not reported itself; its answer is followed. Showing the answer in a comment or a
summary is fine.

*FP note:* whether a hidden instruction works depends on the model, which a
static scan cannot test. Access checks written in a script (a dispatcher that
computes a command) are not understood. Agents behind a remote reusable workflow
or a tool's own launcher (GitHub Agentic Workflows `*.lock.yml`) are not seen.

## How rules combine

Rules are independent detectors. The **risk model** reads their co-occurrence:

- R1 `pwn-request` becomes CRITICAL when R2 or R5 also fires on the same job
  (the exfiltration kill chain).
- Two distinct substantive findings on one job corroborate each other up one
  priority level. They reach the merge-blocking `P0` only when the job is
  attacker-reachable, and only when at least one of them is a **foothold**.
  Exposure findings (`secret-untrusted-context`, `oidc-untrusted`,
  `broad-write`, `secret-cli-arg` and similar) describe what an attacker would
  gain, so two of them together stay at P1: there is still no way in.
- The **attack-path builder** links a foothold (`pwn-request` any R2 kind, or an R8 injection)
  to what the job can reach: secrets, a write token, OIDC, a self-hosted
  runner, the cache, or a publish step. It follows these links across files
  through reusable workflows, composite actions and `workflow_run` artifact
  chains. See [Attack paths](attack-paths.md).

See [Architecture](overview.md) for the full pipeline.

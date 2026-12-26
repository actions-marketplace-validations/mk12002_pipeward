# Pipeward

**Find the attack path through your CI/CD pipelines before an attacker does.**

[![PyPI](https://img.shields.io/pypi/v/pipeward)](https://pypi.org/project/pipeward/)
[![CI](https://github.com/mk12002/pipeward/actions/workflows/ci.yml/badge.svg)](https://github.com/mk12002/pipeward/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mk12002/pipeward/badge)](https://scorecard.dev/viewer/?uri=github.com/mk12002/pipeward)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/mk12002/pipeward/blob/main/LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25455464.svg)](https://doi.org/10.5281/zenodo.25455464)
[![OWASP CI/CD Top 10](https://img.shields.io/badge/OWASP-CI%2FCD%20Top%2010%20mapped-brightgreen)](https://github.com/mk12002/pipeward/blob/main/docs/methodology/owasp-mapping.md)

**[Documentation](https://mk12002.github.io/pipeward/)** ·
**[Evidence](https://mk12002.github.io/pipeward/proof/)** ·
[Use it in CI](#use-it-in-ci) ·
[Security](https://github.com/mk12002/pipeward/blob/main/SECURITY.md)

Pipeward is a static security analyzer for GitHub Actions, GitLab CI, Jenkins, Azure Pipelines and
Forgejo/Gitea Actions.

CI/CD pipelines hold **repository secrets**, carry **write-capable tokens**, and routinely **run code from untrusted pull requests**. One misconfiguration turns that combination into a full repository compromise. Examples: a `pull_request_target` job that checks out PR code, a PR title interpolated into a shell line, a third-party action on a mutable tag.

Pipeward finds those misconfigurations statically and ranks them by **context**: whether an attacker can actually reach the job, and what they get there. Where a foothold links to secrets, a write token, OIDC, a self-hosted runner or a release, it reports an **attack path**. Paths are followed across reusable workflows, composite actions and `workflow_run` artifact chains.

<p align="center">
  <img src="https://raw.githubusercontent.com/mk12002/pipeward/main/docs/images/screenshots/report-overview.png" alt="Pipeward HTML report: grade, priorities and attack-path chains across GitHub Actions, GitLab CI, Jenkins and Azure Pipelines" width="900">
  <br><sub>Real output: the HTML report for a demo repository with pipelines on four CI systems. Every screenshot in this README is generated from the real CLI by <a href="https://github.com/mk12002/pipeward/blob/main/scripts/make_screenshots.py">scripts/make_screenshots.py</a>.</sub>
</p>

**Who it is for:** maintainers of open-source projects that accept outside pull requests, platform and DevSecOps teams that own many pipelines across GitHub, GitLab, Jenkins and Azure DevOps, and security reviewers and auditors who need a ranked, evidence-backed answer to "can a stranger get our secrets through CI?".

**Proven, not promised:** run on **1,041 real pipeline files from 30 well-known projects** (pytorch, next.js, react, grafana, vscode, dotnet/runtime, kafka, gitlab-runner, mesa, forgejo…) on all six supported CI systems, in **13.6 s**, with **zero crashes**. Every claim maps to a test or a screenshot on the [proof page](https://github.com/mk12002/pipeward/blob/main/docs/proof.md).

## Why Pipeward

Good tools exist: [zizmor](https://docs.zizmor.sh/), [poutine](https://github.com/boostsecurityio/poutine), [CodeQL for Actions](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-queries/actions-built-in-queries), [actionlint](https://github.com/rhysd/actionlint). A [2026 comparative study](https://arxiv.org/html/2601.14455) of nine scanners found that *no single tool covers every weakness category*. Here is what Pipeward adds ([detailed comparison](https://github.com/mk12002/pipeward/blob/main/docs/benchmarks/comparison.md)):

| | Typical approach | Pipeward |
|---|---|---|
| **Platforms** | one platform per tool | GitHub, GitLab, Jenkins, Azure Pipelines and Forgejo/Gitea through **one normalized model**. Rules are written once. |
| **Ranking** | fixed per-rule severities | **Trigger-context escalation** plus guard awareness: `if:` event filters, fork checks and maintainer gates propagate through `needs:`. P0 is reserved for attacker-reachable criticals. |
| **Data flow** | direct `${{ }}` sinks | **Taint propagation** through `env:`, `$GITHUB_ENV`/`$GITHUB_OUTPUT`, step and job outputs, known tainted action outputs, and **across files** into reusable workflows and composite actions. |
| **Result** | a flat list of findings | **Attack paths**: entry → foothold → capability, including cross-workflow artifact poisoning, rendered in HTML and as SARIF `codeFlows`. |
| **Adoption** | all or nothing | Config file, per-check disable, inline suppressions, **baselines** for brownfield repos, **verified autofix**, per-file scores and an A–F grade. |

**How it works:** each CI system's files are parsed into one normalized model. Rules, taint and the risk model run once over that model, and attack paths are built from the result:

![Pipeward architecture](https://raw.githubusercontent.com/mk12002/pipeward/main/docs/images/architecture.svg)

## Quickstart

```bash
pip install pipeward      # Python 3.11+; one runtime dependency: ruamel.yaml

pipeward scan .                                   # HTML report in ./pipeward-report/
pipeward scan . --format sarif,md --fail-on P0    # CI merge gate
pipeward fix .                                    # preview verified autofixes as a diff
pipeward explain pwn-request                      # what a check means and how to fix it
```

No install needed to try it: `pipx run pipeward scan .` or `uvx pipeward scan .`.

Try it on the bundled, inert vulnerable fixtures:

```bash
pipeward scan tests/fixtures/chain --no-config --format all --out ./demo-report
# score 0/100 (grade F), 2 attack paths: a pwn-request into a reusable workflow,
# and a pull_request -> workflow_run artifact-poisoning chain
```

![Terminal: pipeward scan and a CI gate with workflow annotations](https://raw.githubusercontent.com/mk12002/pipeward/main/docs/images/screenshots/terminal-scan.png)

`pipeward fix` rewrites what it can fix safely, then re-scans to prove each fix:

![Terminal: pipeward fix shows a verified diff](https://raw.githubusercontent.com/mk12002/pipeward/main/docs/images/screenshots/terminal-fix.png)

## Use it in CI

**GitHub Action.** Annotates the PR diff, writes a job summary, and uploads SARIF to code scanning:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: mk12002/pipeward@<sha> # v0.3.0 (pin a commit SHA)
    with:
      fail-on: P0
      fail-on-attack-path: "true"
      config: none   # on pull_request_target / fork PRs: ignore a .pipeward.yml the PR could change
```

Outputs: `score`, `grade`, `coverage`, `findings`, `attack-paths`, `sarif`. Inputs: `path`, `fail-on`, `fail-on-attack-path`, `require-complete`, `format`, `out`, `upload-sarif`, `config` and `version` (see [docs/integrations.md](https://github.com/mk12002/pipeward/blob/main/docs/integrations.md)). A full workflow is in [examples/pipeward-gate.yml](https://github.com/mk12002/pipeward/blob/main/examples/pipeward-gate.yml).

**GitLab CI.** Findings appear in the merge-request Code Quality widget on every tier. See [templates/gitlab/pipeward.gitlab-ci.yml](https://github.com/mk12002/pipeward/blob/main/templates/gitlab/pipeward.gitlab-ci.yml).

**pre-commit:**

```yaml
repos:
  - repo: https://github.com/mk12002/pipeward
    rev: <tag or sha>
    hooks:
      - id: pipeward
```

**Docker:**

```bash
docker build -t pipeward .
docker run --rm -v "$PWD:/repo" pipeward scan . --format md --out /tmp/r
```

**Any CI:** `pip install pipeward && pipeward scan . --format sarif --fail-on P0`.

Exit codes: `0` clean or below the threshold · `1` gate tripped · `2` usage or configuration error.

A scan that found no pipeline file says "not analyzed", never 100/100, and a file that could not be read removes the grade. Add `--require-complete` to fail the build in both cases.

## Detection rules

48 checks in eight families. `pipeward rules list --checks` prints the live catalog, and [docs/architecture/detection-rules.md](https://github.com/mk12002/pipeward/blob/main/docs/architecture/detection-rules.md) has the full reference.

| Rule | Detects |
|---|---|
| **R1** Dangerous triggers | `pwn-request` (PR-head checkout under `pull_request_target` / `workflow_run` / `issue_comment`, including `gh pr checkout`, `refs/pull/*` fetches and step-output refs), `unsafe-checkout-opt-in`, `dangerous-trigger`, `artifact-poisoning` (cross-run downloads), `credential-persistence`, `self-hosted-pr`, `mr-untrusted-context`, `pr-context-credentials` |
| **R2** Injection | `expression-injection`, **`indirect-injection`** (taint through env, outputs and files), `input-injection`, `env-injection`, `script-injection`, `variable-injection` (GitLab), `groovy-interpolation` (Jenkins), `macro-injection` (Azure) |
| **R3** Supply chain | **`known-vulnerable-action`** (pinned to a version with a published advisory, or to one of 192 commits that attackers planted; says when CISA lists it as exploited; refreshed by `pipeward update`), `unpinned-third-party` / `unpinned-first-party`, `image-mutable-latest` / `image-pinned-tag`, `include-remote` / `include-unpinned` (GitLab), `unpinned-library` (Jenkins), `unpinned-repository-resource` (Azure) |
| **R4** Token permissions | `missing-permissions`, `write-all`, `broad-write`, `oidc-untrusted`, `secrets-inherit` |
| **R5** Secret exposure | `secret-echoed`, `secret-cli-arg`, `secret-untrusted-context`, `overprovisioned-secrets`, `unredacted-secrets`, `debug-logging`, `plaintext-secret` (always redacted in output) |
| **R6** Step integrity | `curl-pipe-shell`, `unverified-download`, `cache-poisoning`, `unsecure-commands` |
| **R7** Unsound conditions | `unsound-condition` (always-true `if:`), `spoofable-bot-check`, `unsound-contains` |
| **R8** AI agents | **`agent-prompt-injection`** (a stranger's issue, comment or pull request text reaches Claude Code, Gemini CLI, Codex, Copilot or a similar agent), `agent-open-trigger` (anyone can start an agent that may run any command), `agent-output-injection` (a later step runs or trusts what the agent wrote) |

Every finding carries `file:line` and a YAML key path, an evidence snippet, severity with an escalation marker, **confidence** (HIGH/MEDIUM/LOW), priority P0–P3, a stable fingerprint, OWASP CI/CD and CWE mappings, and a concrete fix.

Pipeward knows the 2026 GitHub platform changes:

- Since `actions/checkout` v7.0.0 (backported to v6.1.0, v5.1.0, v4.4.0, v3.7.0 and v2.8.0), fork checkout under `pull_request_target`/`workflow_run` is blocked by default. A protected pin caps `pwn-request` confidence, and `allow-unsafe-pr-checkout: true` is its own finding.
- `issue_comment` and manual `git`/`gh` checkouts are not protected, so they still rank fully.
- Since 2 Dec 2026, `pull_request_target` in public repositories also needs an event policy. `dangerous-trigger` points to it.

## AI agents in workflows

A workflow that lets an AI agent read issues hands the agent text written by strangers, and an agent cannot tell a maintainer's instructions from a stranger's. That is how Cline was attacked in February 2026: an issue title steered its triage agent, and the attacker ended up with the npm publishing token ([write-up](https://adnanthekhan.com/posts/clinejection/)). Pipeward run on that workflow, as it was in December 2025:

```text
P0  agent-prompt-injection   claude-issue-triage.yml:42   github.event.issue.title reaches the agent
P0  agent-open-trigger       claude-issue-triage.yml:42   allowed_non_write_users: '*', and Bash is allowed
[CRITICAL] agent-prompt-injection in 'claude-issue-triage' -> secrets, write-token
```

It follows the text in (prompt, environment, a saved file, or "read issue 12 yourself") and the answer out (into a script, a `gh` or `git` command, or the condition of a merge). It reads each action's own settings, so Claude Code with its default access check, or an agent with a short tool list, ranks lower. Whether a model obeys a hidden instruction cannot be tested by a static scan; the finding means that nothing in the workflow stops it.

## Attack paths

A finding says *what* is wrong. An attack path says *what an attacker gets*:

```text
[CRITICAL] artifact poisoning: 'build.yml' -> 'deploy.yml' -> secrets
  entry       An outsider opens a pull request, running 'Build' on their code   build.yml:3
  foothold    Attacker-built output is uploaded as an artifact (job 'build')     build.yml:14
  pivot       Privileged workflow_run job 'deploy' downloads that artifact       deploy.yml:13
  pivot       …and then runs step 'step[1]' in the same workspace                deploy.yml:18
  capability  Reads secrets: FAKE_DEPLOY_TOKEN                                   deploy.yml:18
```

Paths link a foothold (`pwn-request` or any injection) to:

- secrets;
- a write-capable token;
- OIDC;
- a self-hosted runner;
- the cache;
- a publish step.

They follow inherited triggers into reusable workflows and composite actions, and `workflow_run` artifact chains between files. Fork PR builds under plain `pull_request` get no secrets or write token, so only the runner counts there. Use `--fail-on-attack-path` to gate on them. See [docs/architecture/attack-paths.md](https://github.com/mk12002/pipeward/blob/main/docs/architecture/attack-paths.md).

## The risk model

1. **Reachability.** The job's events come from triggers minus `if:` event filters. A recognized guard (fork check, `author_association` gate, non-bot actor gate) lowers confidence. Both propagate through `needs:`.
2. **Escalation.** A finding in an attacker-reachable job gets +1 severity. R1 is exempt because its severity already encodes the trigger.
3. **Severity → priority.** CRITICAL→P0, HIGH→P1, MEDIUM→P2, LOW→P3. **LOW confidence caps at P3**: it is surfaced but never blocks.
4. **Corroboration.** Two distinct rules at MEDIUM+ on one job bump each other one level, but only when at least one of them is a code-execution foothold (an injection or a pwn-request). Exposure findings alone (secrets in reach, broad permissions, OIDC) never corroborate each other, and hygiene findings are excluded.
5. **Score.** Each file starts at 100 and loses `w × min(2, 1 + (n−1)/4)` per (check, priority) group, with w = 50/20/5/1 for P0/P1/P2/P3. Repeats of one check count at a quarter weight, at most double. The **repository score is the weakest file's score**, because one exploitable workflow is enough. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below. A single P0 lands at D.

The full truth table is executable: [tests/test_risk.py](https://github.com/mk12002/pipeward/blob/main/tests/test_risk.py).

## Adopting it on an existing repository

```yaml
# .pipeward.yml (found automatically at the scan root)
exclude: [tests/fixtures/**, vendor/**]
disable: [unverified-download]        # a check kind or a whole rule (R6)
trusted-actions: [my-org/]
fail-on: P1
baseline: .pipeward-baseline.json
```

```bash
pipeward scan . --write-baseline .pipeward-baseline.json   # accept today's findings
pipeward scan . --fail-on P1                                  # gate only on new ones
pipeward fix . --write                                        # apply verified autofixes
```

- **Baselines** match on a fingerprint that excludes line numbers, so editing a file does not resurrect accepted findings. Baselined findings are reported but never scored or gated.
- **Inline suppressions**: `# pipeward: ignore[pwn-request]`, `# pipeward: ignore[R3]` or a bare `# pipeward: ignore`, trailing or on the line above (`//` in Jenkinsfiles). Suppressions are listed in every output, never silent.
- **Autofix** (`credential-persistence`, `expression-injection`, and with `--unsafe` also `missing-permissions`) edits lines in place and keeps comments. Each fix is **verified by re-scanning**: it must remove its finding without adding any other, or it is rolled back. `pipeward fix --check` fails CI when fixes are pending.

See [docs/configuration.md](https://github.com/mk12002/pipeward/blob/main/docs/configuration.md).

## Outputs and integrations

| Format | Use |
|---|---|
| `html` | Self-contained, CSP-hardened report with grade, per-file scores and attack-path chains. No CDN, works offline. |
| `sarif` | SARIF 2.1.0, validated against the official schema. One rule per check, `partialFingerprints`, `security-severity`, attack paths as `codeFlows`. |
| `json` | Canonical, deterministic, everything included. |
| `md` | Sized for a PR comment or job summary. |
| `github` | `::error file=…,line=…::` workflow annotations, also printed to stdout. |
| `gitlab` | GitLab Code Quality JSON. |

`--format` takes a comma list. `all` means `json,html,sarif,md`, and `none` writes no files (for hooks). A committed sample is in [docs/sample-report/](https://github.com/mk12002/pipeward/tree/main/docs/sample-report/).

## Proven on real pipelines

Version 0.3.0 was run against **1,041 pipeline files from 30 well-known projects** on **all six supported CI systems**. Each project was pinned to an exact commit. The scan took **13.6 s** in total and nothing crashed.

| CI system | Projects (examples) | Files |
|---|---|--:|
| GitHub Actions | pytorch, next.js, react, grafana, terraform, node, cpython, home-assistant, fastapi | 662 |
| Azure Pipelines | vscode, dotnet/runtime, terminal, azure-pipelines-yaml | 318 |
| Forgejo / Gitea | forgejo, forgejo runner, gitea act_runner | 34 |
| GitLab CI | gitlab-runner, inkscape, fdroidserver, GNOME gtk, mesa | 21 |
| Jenkins | jenkins, kafka, maven, pipeline-examples | 6 |

The run found 15 parser and precision problems in Pipeward itself. All 15 were fixed before release, each with a regression test. Among them were gitignore negation, GitLab `include: local:`, Azure files with non-default names, duplicate YAML keys, and `echo` lines that never reach the log.

All 8 attack paths it reported were reviewed by hand, and none was confirmed exploitable: the artifact chains use the attacker's data as validated input or run only trusted-branch code. Seven are raised at MEDIUM confidence or below. The eighth is HIGH: a job with secrets checks out pull request code for an AI reviewer, and protects itself by restoring the agent's instruction files from the trusted branch first. A path is a strong reason to look, not a proven hole.

A wider hunt over **9,162 popular repositories** (67,258 workflow files) followed: the highest-ranked results were reviewed by hand against the workflow source. The review hardened precision — nineteen false-positive classes (approval gates, fetch-only PR screening, typed context fields, quoted heredocs, inert comparisons, `workflow_run` upstream trust and branch filters, push-only payloads, fork limits on review events and more), all fixed with regression tests — and it also surfaced a small number of **genuine, outsider-exploitable injection findings** in third-party projects. Following responsible disclosure, those go privately to the affected maintainers first and are not named here until fixed. Per-project tables, the full review and the one-command reproduction are in [docs/benchmarks/evaluation.md](https://github.com/mk12002/pipeward/blob/main/docs/benchmarks/evaluation.md).

**Quality bar:**

- **Tests:** 777 tests, 97% coverage, ruff and mypy clean. The tests are unit tests plus end-to-end runs of the real CLI, the GitHub Action script, the pre-commit hook and the GitLab template.
- **Security in CI:** bandit and pip-audit run on every commit.
- **Formats:** SARIF output is validated against the official 2.1.0 schema.
- **Catalog:** every check is tested and documented, and a test enforces it.
- **Self-scan:** Pipeward scans itself at **100/100 (grade A)** in CI, including its own GitHub Action.

Every claim in this README is mapped to its test or screenshot on the **[proof page](https://github.com/mk12002/pipeward/blob/main/docs/proof.md)**.

## CLI reference

```text
pipeward scan [path]   --format LIST  --out DIR  --fail-on P0..P3  --fail-on-attack-path
                         --require-complete
                         --platforms github,gitlab,jenkins,azure,forgejo,gitea
                         --exclude GLOB  --disable RULE_OR_CHECK  --trusted-actions PREFIX
                         --config FILE | --no-config  --baseline FILE  --write-baseline FILE
                         --advisory-db FILE  --quiet  -v/-vv
pipeward fix [path]    [--write | --check]  [--unsafe]  [--exclude GLOB]
pipeward explain NAME  [--ai [--ai-provider P] [--ai-model M]]   # a check kind (pwn-request) or a rule (R1)
pipeward rules list [--checks]
pipeward update        [--out FILE] [--check]   # refresh the advisory data (online)
pipeward version | --version
```

Full reference: [docs/cli.md](https://github.com/mk12002/pipeward/blob/main/docs/cli.md).

**Offline by default, current when you want it.** A scan never touches the network. The one data-driven check, `known-vulnerable-action`, reads an advisory snapshot that ships with each release; `pipeward update` refreshes it from the GitHub Advisory Database, CISA's list of exploited vulnerabilities and FIRST's EPSS scores. `pipeward explain NAME` prints a fixed, reviewed explanation plus authoritative OWASP and CWE links; add `--ai` for an optional, clearly-labeled AI note from **the provider you choose** (Anthropic, OpenAI, Gemini, OpenRouter, Azure OpenAI, or any OpenAI-compatible endpoint such as Ollama), using your own key. It never affects detection, scores or gating, and sends no repository content ([details](https://github.com/mk12002/pipeward/blob/main/docs/cli.md#--ai-an-optional-note-from-the-ai-provider-you-choose)).

## Project layout

```text
src/pipeward/
  core/        models · engine (discover, parse, link, rules, risk) · taint · risk
               attack_paths · config · baseline
  platforms/   github_actions (also Forgejo/Gitea, composite actions) · gitlab_ci
               jenkins · azure_pipelines
  rules/       R1–R8 written once against the model · catalog (48 checks)
  emitters/    json · html · sarif · md · github annotations · gitlab code quality
  fix.py  cli.py
action.yml  .pre-commit-hooks.yaml  Dockerfile  templates/gitlab/
tests/       777 tests: truth table, determinism, inertness, SARIF schema, hostile input, end-to-end
docs/        MkDocs site: architecture, threat model, benchmarks, methodology
```

## Test fixtures are inert by law

The repository ships deliberately vulnerable fixtures. They have real injection sinks and real pwn-request triggers, but harmless `echo` payloads, `example.com` URLs and fake-marked secrets. [tests/test_inertness.py](https://github.com/mk12002/pipeward/blob/main/tests/test_inertness.py) enforces this on every run.

## Standards mapping

Every check maps to the [OWASP Top 10 CI/CD Security Risks](https://github.com/mk12002/pipeward/blob/main/docs/methodology/owasp-mapping.md) and a CWE. Pipeward has detection coverage for **9 of the 10 risks**, every one except SEC-8 (ungoverned third-party services, which is an organizational control). It also acts as the enforcement gate for SEC-1.

## Guarantees and limitations

**Guarantees** (see the [threat model](https://github.com/mk12002/pipeward/blob/main/docs/threat-model/overview.md)):

- Never executes pipeline content.
- No network access at scan time.
- Malformed input becomes a LOW finding, never a crash.
- Detected secrets are redacted in every format.
- Output is byte-deterministic.
- Autofixes are verified by a re-scan; a fix that adds any finding is rolled back.
- Safe on hostile input. A pull request cannot inject terminal escapes, HTML, Markdown links or workflow commands into the output. YAML bombs, deep nesting, binary files and pathological lines are refused or handled in linear time. Symlinks and config paths that point outside the repository are refused.

**Limitations.** Read these before trusting a clean scan:

- Reachability is static and approximate, and confidence reflects that.
- Remote reusable workflows and actions are not fetched; the scan stays offline.
- Taint does not follow values through files written to disk or through arbitrary scripts.
- Jenkins/Groovy parsing is best-effort and capped at MEDIUM confidence.
- Entropy-based secret detection has false positives (LOW confidence).
- **A clean scan is evidence, not proof.**

## Security

Report a vulnerability in Pipeward privately through
[GitHub's private reporting](https://github.com/mk12002/pipeward/security/advisories/new), never in a public issue.
The policy is in [SECURITY.md](https://github.com/mk12002/pipeward/blob/main/SECURITY.md).

## Documentation

- [Documentation site](https://mk12002.github.io/pipeward/): installation, CLI, configuration, Python API and examples.
- [Comparison](https://github.com/mk12002/pipeward/blob/main/docs/benchmarks/comparison.md) and [evaluation](https://github.com/mk12002/pipeward/blob/main/docs/benchmarks/evaluation.md).
- [Roadmap](https://github.com/mk12002/pipeward/blob/main/docs/research-notes/roadmap.md).
- [RELEASING.md](https://github.com/mk12002/pipeward/blob/main/RELEASING.md) and [CHANGELOG.md](https://github.com/mk12002/pipeward/blob/main/CHANGELOG.md).

## Contributing

Found a false positive or a missed pattern? [Open an issue](https://github.com/mk12002/pipeward/issues).
Every report becomes a regression test.

To add a platform (a parser) or a check (one function plus a catalog entry), see
[CONTRIBUTING.md](https://github.com/mk12002/pipeward/blob/main/CONTRIBUTING.md). If Pipeward saved you an audit, a star helps other maintainers find it.

## Citation

If you use Pipeward in research or tooling, please cite it. GitHub's **Cite this repository** button
reads [CITATION.cff](https://github.com/mk12002/pipeward/blob/main/CITATION.cff). This DOI always resolves to the latest version:

```bibtex
@software{kumar_pipeward,
  author    = {Kumar, Mohit},
  title     = {Pipeward: a static security analyzer for {CI/CD} pipeline definitions},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25455464},
  url       = {https://github.com/mk12002/pipeward}
}
```

<!-- toolbox:start -->
## More tools from the same author

Pipeward is part of a family of open-source security scanners by [Mohit Kumar](https://github.com/mk12002),
built on the same principles: static analysis, offline by default, SARIF output for code scanning,
a GitHub Action, and the Apache-2.0 license.

| Tool | The question it answers | Install |
|---|---|---|
| [Hornwork](https://github.com/mk12002/Hornwork) | Is this AI agent setup (MCP servers, models, skills, hooks, `CLAUDE.md`) safe to run? | `pip install hornwork` |
| [Stowscan](https://github.com/mk12002/stowscan) | Is this repository safe to open, install and build? | `pip install stowscan` |
| [Permtrail](https://github.com/mk12002/permtrail) | Who in my Kubernetes cluster can become cluster-admin, and how? | `pip install permtrail` |
| [pqsift](https://github.com/mk12002/pqsift) | Which cryptography will quantum computers break, and what do I fix first? | `pip install pqsift` |
<!-- toolbox:end -->

## Author and license

Created and maintained by [Mohit Kumar](https://github.com/mk12002)
(ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)).

Licensed under [Apache-2.0](https://github.com/mk12002/pipeward/blob/main/LICENSE). If you redistribute it, keep the [LICENSE](https://github.com/mk12002/pipeward/blob/main/LICENSE) and
[NOTICE](https://github.com/mk12002/pipeward/blob/main/NOTICE) files.

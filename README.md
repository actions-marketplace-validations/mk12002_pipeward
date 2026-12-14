<div align="center">

# 🛡️ Pipeward

**Static security analyzer for CI/CD pipelines: GitHub Actions · GitLab CI · Jenkins · Azure Pipelines · Forgejo/Gitea Actions**

*A ward for your CI/CD pipelines: find the attack path before an attacker does.*

[![python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![license](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)
[![sarif](https://img.shields.io/badge/output-SARIF%20·%20JSON%20·%20HTML%20·%20MD%20·%20annotations%20·%20Code%20Quality-4f8cc9)](#outputs-and-integrations)
[![offline](https://img.shields.io/badge/scan-100%25%20offline-46a758)](docs/threat-model/overview.md)
<!-- DOI badge: replace after your first Zenodo-archived release — see RELEASING.md
[![DOI](https://zenodo.org/badge/DOICODE.svg)](https://doi.org/10.5281/zenodo.XXXXXXX) -->
[![OWASP CI/CD](https://img.shields.io/badge/OWASP-CI%2FCD%20Top%2010%20mapped-000?logo=owasp)](docs/methodology/owasp-mapping.md)

</div>

---

CI/CD pipelines hold **repository secrets**, carry **write-capable tokens**, and routinely **run code from untrusted pull requests**. One misconfiguration turns that combination into a full repository compromise. Examples: a `pull_request_target` job that checks out PR code, a PR title interpolated into a shell line, a third-party action on a mutable tag.

Pipeward finds those misconfigurations statically and ranks them by **context**: whether an attacker can actually reach the job, and what they get there. Where a foothold links to secrets, a write token, OIDC, a self-hosted runner or a release, it reports an **attack path**. Paths are followed across reusable workflows, composite actions and `workflow_run` artifact chains.

![Pipeward architecture](docs/images/architecture.svg)

## Why Pipeward

Good tools exist: [zizmor](https://docs.zizmor.sh/), [poutine](https://github.com/boostsecurityio/poutine), [CodeQL for Actions](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-queries/actions-built-in-queries), [actionlint](https://github.com/rhysd/actionlint). A [2026 comparative study](https://arxiv.org/html/2601.14455) of nine scanners found that *no single tool covers every weakness category*. Here is what Pipeward adds ([detailed comparison](docs/benchmarks/comparison.md)):

| | Typical approach | Pipeward |
|---|---|---|
| **Platforms** | one platform per tool | GitHub, GitLab, Jenkins, Azure Pipelines and Forgejo/Gitea through **one normalized model**. Rules are written once. |
| **Ranking** | fixed per-rule severities | **Trigger-context escalation** plus guard awareness: `if:` event filters, fork checks and maintainer gates propagate through `needs:`. P0 is reserved for attacker-reachable criticals. |
| **Data flow** | direct `${{ }}` sinks | **Taint propagation** through `env:`, `$GITHUB_ENV`/`$GITHUB_OUTPUT`, step and job outputs, known tainted action outputs, and **across files** into reusable workflows and composite actions. |
| **Result** | a flat list of findings | **Attack paths**: entry → foothold → capability, including cross-workflow artifact poisoning, rendered in HTML and as SARIF `codeFlows`. |
| **Adoption** | all or nothing | Config file, per-check disable, inline suppressions, **baselines** for brownfield repos, **verified autofix**, per-file scores and an A–F grade. |

## Quickstart

```bash
pip install pipeward      # Python 3.11+; one runtime dependency: ruamel.yaml
                          # (from a checkout before the first PyPI release: pip install -e .)

pipeward scan .                                   # HTML report in ./pipeward-report/
pipeward scan . --format sarif,md --fail-on P0    # CI merge gate
pipeward fix .                                    # preview verified autofixes as a diff
pipeward explain pwn-request                      # what a check means and how to fix it
```

Try it on the bundled, inert vulnerable fixtures:

```bash
pipeward scan tests/fixtures/chain --no-config --format all --out ./demo-report
# score 0/100 (grade F), 2 attack paths: a pwn-request into a reusable workflow,
# and a pull_request -> workflow_run artifact-poisoning chain
```

![Terminal output](docs/images/terminal.svg)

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
  - uses: mk12002/pipeward@<sha> # v0.2.0 (pin a commit SHA)
    with:
      fail-on: P0
      fail-on-attack-path: "true"
```

Outputs: `score`, `grade`, `findings`, `attack-paths`, `sarif`. A full workflow is in [examples/pipeward-gate.yml](examples/pipeward-gate.yml).

**GitLab CI.** Findings appear in the merge-request Code Quality widget on every tier. See [templates/gitlab/pipeward.gitlab-ci.yml](templates/gitlab/pipeward.gitlab-ci.yml).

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

## Detection rules

44 checks in seven families. `pipeward rules list --checks` prints the live catalog, and [docs/architecture/detection-rules.md](docs/architecture/detection-rules.md) has the full reference.

| Rule | Detects |
|---|---|
| **R1** Dangerous triggers | `pwn-request` (PR-head checkout under `pull_request_target` / `workflow_run` / `issue_comment`, including `gh pr checkout`, `refs/pull/*` fetches and step-output refs), `unsafe-checkout-opt-in`, `dangerous-trigger`, `artifact-poisoning` (cross-run downloads), `credential-persistence`, `self-hosted-pr`, `mr-untrusted-context`, `pr-context-credentials` |
| **R2** Injection | `expression-injection`, **`indirect-injection`** (taint through env, outputs and files), `input-injection`, `env-injection`, `script-injection`, `variable-injection` (GitLab), `groovy-interpolation` (Jenkins), `macro-injection` (Azure) |
| **R3** Supply chain | `unpinned-third-party` / `unpinned-first-party`, `image-mutable-latest` / `image-pinned-tag`, `include-remote` / `include-unpinned` (GitLab), `unpinned-library` (Jenkins), `unpinned-repository-resource` (Azure) |
| **R4** Token permissions | `missing-permissions`, `write-all`, `broad-write`, `oidc-untrusted`, `secrets-inherit` |
| **R5** Secret exposure | `secret-echoed`, `secret-cli-arg`, `secret-untrusted-context`, `overprovisioned-secrets`, `unredacted-secrets`, `debug-logging`, `plaintext-secret` (always redacted in output) |
| **R6** Step integrity | `curl-pipe-shell`, `unverified-download`, `cache-poisoning`, `unsecure-commands` |
| **R7** Unsound conditions | `unsound-condition` (always-true `if:`), `spoofable-bot-check`, `unsound-contains` |

Every finding carries `file:line` and a YAML key path, an evidence snippet, severity with an escalation marker, **confidence** (HIGH/MEDIUM/LOW), priority P0–P3, a stable fingerprint, OWASP CI/CD and CWE mappings, and a concrete fix.

Pipeward knows the 2026 GitHub platform changes:

- Since `actions/checkout` v7.0.0 (backported to v6.1.0, v5.1.0, v4.4.0, v3.7.0 and v2.8.0), fork checkout under `pull_request_target`/`workflow_run` is blocked by default. A protected pin caps `pwn-request` confidence, and `allow-unsafe-pr-checkout: true` is its own finding.
- `issue_comment` and manual `git`/`gh` checkouts are not protected, so they still rank fully.
- Since 2 Dec 2026, `pull_request_target` in public repositories also needs an event policy. `dangerous-trigger` points to it.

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

They follow inherited triggers into reusable workflows and composite actions, and `workflow_run` artifact chains between files. Fork PR builds under plain `pull_request` get no secrets or write token, so only the runner counts there. Use `--fail-on-attack-path` to gate on them. See [docs/architecture/attack-paths.md](docs/architecture/attack-paths.md).

## The risk model

1. **Reachability.** The job's events come from triggers minus `if:` event filters. A recognized guard (fork check, `author_association` gate, non-bot actor gate) lowers confidence. Both propagate through `needs:`.
2. **Escalation.** A finding in an attacker-reachable job gets +1 severity. R1 is exempt because its severity already encodes the trigger.
3. **Severity → priority.** CRITICAL→P0, HIGH→P1, MEDIUM→P2, LOW→P3. **LOW confidence caps at P3**: it is surfaced but never blocks.
4. **Corroboration.** Two distinct rules at MEDIUM+ on one job bump each other one level. Hygiene findings are excluded.
5. **Score.** Each file starts at 100 and loses `w × min(2, 1 + (n−1)/4)` per (check, priority) group, with w = 50/20/5/1 for P0/P1/P2/P3. Repeats of one check count at a quarter weight, at most double. The **repository score is the weakest file's score**, because one exploitable workflow is enough. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below. A single P0 lands at D.

The full truth table is executable: [tests/test_risk.py](tests/test_risk.py).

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

See [docs/configuration.md](docs/configuration.md).

## Outputs and integrations

| Format | Use |
|---|---|
| `html` | Self-contained, CSP-hardened report with grade, per-file scores and attack-path chains. No CDN, works offline. |
| `sarif` | SARIF 2.1.0, validated against the official schema. One rule per check, `partialFingerprints`, `security-severity`, attack paths as `codeFlows`. |
| `json` | Canonical, deterministic, everything included. |
| `md` | Sized for a PR comment or job summary. |
| `github` | `::error file=…,line=…::` workflow annotations, also printed to stdout. |
| `gitlab` | GitLab Code Quality JSON. |

`--format` takes a comma list. `all` means `json,html,sarif,md`, and `none` writes no files (for hooks). A committed sample is in [docs/sample-report/](docs/sample-report/).

## Proven on real pipelines

Version 0.2.0 was run against **163 pipeline files from 11 well-known projects**: home-assistant, node, cpython, fastapi, ultralytics, actions/runner, rust, TanStack Query, flask, jenkinsci/pipeline-examples and microsoft/azure-pipelines-yaml. It finished in **1.9 s** with **zero crashes**. It surfaced 5 attack paths, all patterns that hold up on manual review. Two found false-positive classes were fixed before release: same-run artifact downloads, and fork-PR capabilities. Details are in [docs/benchmarks/evaluation.md](docs/benchmarks/evaluation.md).

**Quality bar:** 382 tests (unit and end-to-end: the CLI, the GitHub Action script, the pre-commit hook and the GitLab template are all run in CI), 98% coverage, ruff and mypy clean, and every check kind tested and documented (enforced by a test). SARIF output is validated against the official 2.1.0 schema. **Pipeward scans itself at 100/100 (grade A)** in CI, including its own GitHub Action.

## CLI reference

```text
pipeward scan [path]   --format LIST  --out DIR  --fail-on P0..P3  --fail-on-attack-path
                         --platforms github,gitlab,jenkins,azure,forgejo,gitea
                         --exclude GLOB  --disable RULE_OR_CHECK  --trusted-actions PREFIX
                         --config FILE | --no-config  --baseline FILE  --write-baseline FILE
                         --quiet  -v/-vv
pipeward fix [path]    [--write | --check]  [--unsafe]  [--exclude GLOB]
pipeward explain NAME  # a check kind (pwn-request) or a rule (R1)
pipeward rules list [--checks]
pipeward version | --version
```

Full reference: [docs/cli.md](docs/cli.md).

## Project layout

```text
src/pipeward/
  core/        models · engine (discover, parse, link, rules, risk) · taint · risk
               attack_paths · config · baseline
  platforms/   github_actions (also Forgejo/Gitea, composite actions) · gitlab_ci
               jenkins · azure_pipelines
  rules/       R1–R7 written once against the model · catalog (44 checks)
  emitters/    json · html · sarif · md · github annotations · gitlab code quality
  fix.py  cli.py
action.yml  .pre-commit-hooks.yaml  Dockerfile  templates/gitlab/
tests/       382 tests: truth table, determinism, inertness, SARIF schema, end-to-end
docs/        MkDocs site: architecture, threat model, benchmarks, methodology
```

## Guarantees and limitations

**Guarantees** (see the [threat model](docs/threat-model/overview.md)):

- Never executes pipeline content.
- No network access at scan time.
- Malformed input becomes a LOW finding, never a crash.
- Detected secrets are redacted in every format.
- Output is byte-deterministic.
- Autofixes are verified by a re-scan.

**Limitations.** Read these before trusting a clean scan:

- Reachability is static and approximate, and confidence reflects that.
- Remote reusable workflows and actions are not fetched; the scan stays offline.
- Taint does not follow values through files written to disk or through arbitrary scripts.
- Jenkins/Groovy parsing is best-effort and capped at MEDIUM confidence.
- Entropy-based secret detection has false positives (LOW confidence).
- **A clean scan is evidence, not proof.**

## Test fixtures are inert by law

The repository ships deliberately vulnerable fixtures. They have real injection sinks and real pwn-request triggers, but harmless `echo` payloads, `example.com` URLs and fake-marked secrets. [tests/test_inertness.py](tests/test_inertness.py) enforces this on every run.

## Standards mapping

Every check maps to the [OWASP Top 10 CI/CD Security Risks](docs/methodology/owasp-mapping.md) and a CWE. Pipeward has detection coverage for **9 of the 10 risks**, every one except SEC-8 (ungoverned third-party services, which is an organizational control). It also acts as the enforcement gate for SEC-1.

## Contributing and docs

- [CONTRIBUTING.md](CONTRIBUTING.md): add a platform (a parser) or a check (one function plus a catalog entry).
- [Comparison](docs/benchmarks/comparison.md) and [evaluation](docs/benchmarks/evaluation.md).
- [Roadmap](docs/research-notes/roadmap.md).
- [RELEASING.md](RELEASING.md) and [CHANGELOG.md](CHANGELOG.md).

## Citing Pipeward

This project ships a [`CITATION.cff`](CITATION.cff). Once a release is archived on Zenodo (see [RELEASING.md](RELEASING.md)) it will have a DOI. Until then, cite the repository:

```
Pipeward contributors. Pipeward: a static security analyzer for CI/CD
pipeline definitions. https://github.com/mk12002/pipeward
```

## License

Apache-2.0.

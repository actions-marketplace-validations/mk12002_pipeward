# Changelog

## 0.2.0 — unreleased

The release that turns Pipeward from a ranked scanner into a full
pipeline-security platform: five CI systems, cross-file taint, attack paths,
and the tooling to adopt it on real repositories.

### Renamed: Portcullis → Pipeward
The project was called **Portcullis** up to 0.1.0. That name is taken on PyPI
by an unrelated project and used by 170+ other repositories, including a
Docker Inc. credential-redaction library in the same space, so 0.2.0 ships
under a unique, short name:

| | 0.1.0 | 0.2.0 |
|---|---|---|
| Install | `pip install portcullis-scanner` | `pip install pipeward` |
| Command | `portcullis scan .` | `pipeward scan .` (or `python -m pipeward`) |
| Python package | `import portcullis` | `import pipeward` |
| Config file | `.portcullis.yml` | `.pipeward.yml` |
| Suppression | `# portcullis: ignore[...]` | `# pipeward: ignore[...]` |
| Report directory | `./portcullis-report` | `./pipeward-report` |
| GitHub Action | `mk12002/Portcullis` | `mk12002/pipeward` |
| pre-commit hook id | `portcullis` | `pipeward` |
| GitLab template | `portcullis.gitlab-ci.yml`, `PORTCULLIS_FAIL_ON` | `pipeward.gitlab-ci.yml`, `PIPEWARD_FAIL_ON` |

Rename these in existing configuration when upgrading.

### Breaking changes
- **SARIF `ruleId` is now the check kind** (`pwn-request`), not the rule
  family (`R1`). The family moves to `properties.rule_family`. Code-scanning
  alerts from 0.1.0 will be closed and reopened once under the new ids.
- **Score formula.** Per-file score is
  `100 − Σ w·min(2, 1+(n−1)/4)` over (check, priority) groups, with
  w = 50/20/5/1. The repository score is the weakest file's score, and there
  is a new A–F grade. Scores are not comparable with 0.1.0.
- **`artifact-poisoning`** now fires only on downloads from *another* run
  (`run-id`, third-party downloaders, `gh run download`, github-script
  artifact APIs). Same-run `actions/download-artifact` is no longer flagged.
- **Default platforms** are now all six (`github, gitlab, jenkins, azure,
  forgejo, gitea`) for both the CLI and `ScanConfig`.

### Platforms
- **Azure Pipelines**: stages, jobs, deployment strategies, script tasks,
  PR triggers, repository resources, variables and agent pools.
- **Forgejo / Gitea Actions** (`.forgejo/workflows`, `.gitea/workflows`).
- **GitHub composite actions** (`action.yml`) and reusable workflows are
  parsed as their own flavors with typed inputs.
- GitLab `include:` (remote, project, component, template, local) and Jenkins
  shared libraries (`@Library`, `library`) are modelled.

### Analysis
- **Cross-file linking.** Local reusable workflows and composite actions
  inherit their callers' untrusted triggers and tainted inputs. Linking
  repeats until nothing changes.
- **Indirect taint** through `env:`, `$GITHUB_ENV`/`$GITHUB_OUTPUT`, step
  outputs, `needs.*.outputs` and known tainted action outputs.
- **Guard-aware reachability.** `if:` event filters, fork,
  `author_association` and actor guards, all propagated through `needs:`.
- **Attack paths**: entry → foothold → capability (secrets, write token,
  OIDC, self-hosted runner, cache, publish), including `workflow_run`
  artifact chains across files. Fork-PR builds are credited only with the
  runner. Paths appear in every format, including as SARIF `codeFlows`.
- **2026 platform awareness.** `actions/checkout` fork-checkout protection
  (v7.0.0 and backports) caps `pwn-request` confidence; issue_comment and
  manual `gh`/`git` checkouts are still ranked fully; the December 2026
  `pull_request_target` event policy is referenced.

### New checks (17; 44 in total)
- R1 `unsafe-checkout-opt-in`; `pwn-request` now also catches
  `gh pr checkout`, `refs/pull/*` fetches, head-repository checkouts and
  step-output refs.
- R2 `indirect-injection`, `input-injection`, `macro-injection` (Azure).
- R3 `include-remote`, `include-unpinned` (GitLab), `unpinned-library`
  (Jenkins), `unpinned-repository-resource` (Azure).
- R4 `oidc-untrusted`.
- R5 `overprovisioned-secrets`, `unredacted-secrets`, `debug-logging`.
- R6 `cache-poisoning`.
- **R7 Unsound conditions** (new family): `unsound-condition`,
  `spoofable-bot-check`, `unsound-contains`.
- `parse-error` is now a catalogued check (R0).
- Every check has a catalog entry with OWASP CI/CD and CWE mappings.

### Adoption
- **`.pipeward.yml`** with `exclude`, `disable`, `platforms`,
  `trusted-actions`, `fail-on`, `baseline`, `format`, `out`. Unknown keys are
  errors.
- `--exclude`, `--disable` (rule or check), `--config` / `--no-config`.
- **Baselines** (`--write-baseline`, `--baseline`) based on line-independent
  finding fingerprints, which are also published as SARIF
  `partialFingerprints`.
- Inline suppressions accept check kinds (`ignore[pwn-request]`) as well as
  rule ids.
- **`pipeward fix`**: verified autofix for `credential-persistence`,
  `expression-injection`, and with `--unsafe` also `missing-permissions`.
  `--write` applies the fixes and `--check` gates CI.
- **`pipeward explain <check|rule>`**, `rules list --checks`,
  `--version`.
- `--fail-on-attack-path`.

### Outputs and integrations
- New formats: `github` (workflow annotations) and `gitlab` (Code Quality).
  `--format` takes a comma list, plus `all` and `none`.
- HTML: grade badge, attack-path chain cards, per-file scores, and a
  baselined section. Markdown: grade, attack paths and a baseline note.
- SARIF: one rule per check with OWASP and CWE tags and
  `security-severity`; attack paths as results with `codeFlows`.
- **GitHub Action** (`action.yml`): annotations, job summary, SARIF upload,
  and outputs `score`, `grade`, `findings`, `attack-paths`, `sarif`.
- **pre-commit hook**, **Dockerfile**, **GitLab CI template**.

### Fixes
- The release workflow never published: its `if: env.PYPI_API_TOKEN` read
  a variable that was only defined on the step. Publishing now uses PyPI
  Trusted Publishing (OIDC) in a dedicated `pypi` environment.
- Console output no longer crashes on legacy Windows code pages (annotations,
  `explain`, `rules list`).
- `issue_comment` workflows checking out `refs/pull/N/head` were not detected
  as `pwn-request`.
- All workflow actions were updated to current SHA pins.
- `fix --write` rewrote every line ending of a
  CRLF file to LF; the file's line endings and final newline are now kept.
- Action references are case-insensitive on GitHub, but `Actions/Checkout`
  was not recognized as `actions/checkout` (missed pwn-requests, cache and
  publish steps). Names are now normalized.
- An `--exclude` / `exclude:` pattern starting with `./.` (e.g.
  `./.github/**`) lost its leading dot and excluded nothing.
- GitLab: `only: {refs: [merge_requests]}` and jobs with unconditional
  rules under a workflow-level MR rule were not treated as MR-reachable.
- `docker/build-push-action` without `push: true` and `changesets/action`
  without `publish:` were counted as publish steps.
- A config-file `out:` was resolved against the working directory; it is now
  relative to the config file, like `baseline:`.

### Quality
- 382 tests (unit, plus end-to-end tests that drive the CLI, the Action
  script, the pre-commit hook and the GitLab template), 98% coverage. CI enforces a 90% coverage floor, tests on
  Windows, smoke-tests the Action, and requires a 100/100 self-scan.
- Validated on 163 real pipeline files from 11 projects (see
  `docs/benchmarks/evaluation.md`).

### Packaging and product hardening (since 0.1.0)

#### Packaging
- **`src/` layout** (`src/pipeward/`) — the standard package layout that
  prevents accidental imports of the working tree instead of the installed
  package. `pip install .` / `pip install -e .` unchanged for users.
- Ships **type information** (`py.typed`, PEP 561) so downstream `mypy` sees the
  API. Verified `python -m build` produces a valid sdist + wheel that pass
  `twine check`, and a clean-venv wheel install exposes the `pipeward` command
  with **only `ruamel.yaml`** as a runtime dependency.
- Added `requirements.txt` / `requirements-dev.txt` (mirroring pyproject),
  richer `[project.urls]`, and a `docs` extra (`mkdocs-material`).

#### Observability
- **Logging** (`pipeward.logging_config`): stderr, silent by default,
  `-v`/`-vv` for INFO/DEBUG. As a library it never configures the host app's
  logging. Console summary made ASCII-safe for legacy Windows terminals.

#### Project scaffolding
- `examples/` — runnable example repos (vulnerable + clean), a Python-API
  script, and a copy-paste CI-gate workflow.
- **MkDocs Material** documentation site (`mkdocs.yml` + `docs/*.md`), buildable
  and deployable to GitHub Pages via a workflow.
- `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`, GitHub issue/PR templates,
  Dependabot (pip + actions), and CI/CodeQL/release/docs workflows — all
  SHA-pinned and least-privilege, so they pass Pipeward's own dogfood scan.
- `docs/BENCHMARKS` — measured throughput (~360 files/s synthetic; 66 real files
  in ~1.4 s, zero crashes).

## 0.1.0 — 2026-07-19

Initial release.

### Core
- Normalized pipeline model shared by all platform parsers; rules written once.
- Risk model: trigger-context escalation (+1 severity in untrusted-reachable
  jobs), deterministic P0–P3 priority (severity × confidence ×
  corroboration), transparent 0–100 score.
- Lightweight taint analysis: curated untrusted-source lists per platform,
  run-sink vs. env-routed distinction.

### Platforms
- GitHub Actions (full fidelity): triggers, permissions, matrix, reusable
  workflows (shallow), container/service images.
- GitLab CI: rules/only → MR-trigger mapping, variables, images.
- Jenkins (best-effort structural Groovy parse, confidence capped at MEDIUM).

### Rules (6 rules, ~25 checks)
- R1 dangerous triggers: pwn-request, dangerous-trigger, self-hosted-pr,
  mr-untrusted-context, pr-context-credentials, **artifact-poisoning**,
  **credential-persistence**.
- R2 expression injection: expression-injection, script-injection
  (github-script), **env-injection** (`$GITHUB_ENV`/`$GITHUB_OUTPUT`/
  `$GITHUB_PATH`), variable-injection (GitLab), groovy-interpolation
  (Jenkins).
- R3 pinning: unpinned-third-party, unpinned-first-party,
  image-mutable-latest, image-pinned-tag.
- R4 permissions: missing-permissions, write-all, broad-write,
  **secrets-inherit**.
- R5 secret exposure: secret-echoed, secret-cli-arg, secret-untrusted-context,
  plaintext-secret (redacted everywhere).
- R6 step integrity: curl-pipe-shell, unverified-download,
  **unsecure-commands**.
- R0 parse errors surface as LOW findings; malformed input never crashes a scan.

(Bolded checks were added after a landscape review against zizmor, poutine,
actionlint, and the ARGUS paper — see docs/benchmarks/comparison.md.)

### Interface
- `pipeward scan` with `--format json|html|sarif|md|all`, `--out`,
  `--fail-on P0..P3` exit-code gate, `--platforms`, `--trusted-actions`,
  `--quiet`; `pipeward rules list`; `pipeward version`.
- Inline suppressions: `# pipeward: ignore` / `# pipeward: ignore[R2,R5]`
  (trailing or line-above; `//` for Jenkinsfiles), reported in every output.
- Deterministic output in all four formats (timestamp excepted).

### Calibration (from a real-world evaluation — see docs/benchmarks/evaluation.md)
Running against 66 pipeline files from 10 well-known OSS projects (flask,
fastapi, requests, actions/runner, gitlab-runner, jenkinsci/pipeline-examples,
…) surfaced two calibration bugs, both fixed with regression tests:
- **Corroboration no longer over-escalates to P0.** Hygiene findings (e.g.
  tag-pinned `docker/*` actions + broad-write) on a *trusted-trigger* job now
  floor at P1; P0 is reserved for attacker-reachable criticals. Cut spurious
  P0s on the dataset from 9 to 3.
- **Plaintext-secret precision.** A non-secret-key denylist (job/artifact
  `name`, `platforms`, URLs, refs…) plus rejection of path/list/URL-shaped
  values eliminated 9 false positives with no loss of genuine detections.
- Verified head-to-head vs zizmor 1.27.0: directional agreement on repo health,
  and Pipeward scanned the GitLab/Jenkins files zizmor cannot.

### Security hardening (the parser processes untrusted repos)
A self-security-review found and fixed a real denial-of-service, plus added
defense-in-depth. All covered by `tests/test_security.py`:
- **YAML alias-bomb ("billion laughs") DoS — FIXED.** A 514-byte file with an
  alias bomb under `env:` made the rules phase run ~6 s (10⁷ nodes); two more
  levels would hang ~10 min. A bounded node-budget walk now refuses such files
  in ~0.6 s while leaving legitimate anchor reuse untouched.
- **Oversized-file and deep-nesting resource exhaustion — bounded.** 2 MB file
  cap; deep recursion degrades to a LOW finding, never a crash.
- **Symlink traversal — blocked.** Symlinked pipeline files are skipped, so a
  malicious repo can't read arbitrary host files into the report.
- **HTML report XSS — hardened.** All evidence was already HTML-escaped; added a
  strict `Content-Security-Policy` (`default-src 'none'`) so the self-contained
  report can never execute script or make a network request.
- Confirmed clean: no `eval`/`exec`/`subprocess`/`pickle`/unsafe-YAML sinks; the
  round-trip loader cannot construct arbitrary Python objects.

### Safety & quality
- 175 tests, 95% coverage: risk truth table, taint cases,
  determinism-under-shuffle, per-platform known-answer fixtures, emitter
  byte-determinism, secret redaction (verified on real data: 0 leaks), CLI exit
  codes, edge cases, automated inertness guard, and a dogfood test asserting
  Pipeward's own CI passes its own scan at 100/100. Every rule `kind` the
  engine can emit has an explicit test.
- **SARIF output is validated against the official SARIF 2.1.0 JSON schema** in
  the test suite (`tests/test_sarif_schema.py`, schema vendored at
  `tests/schema/`); the inert fixtures additionally validate against the real
  GitHub Actions and GitLab CI schemas. `jsonschema` is a dev-only dependency —
  the tool's runtime still has the single dependency `ruamel.yaml`.
- Threat model, honest limitations, Apache-2.0.

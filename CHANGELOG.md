# Changelog

All notable changes to Pipeward are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] — 2026-12-26

### Read first if you upgrade

- **A scan that checked nothing no longer passes.** With no pipeline file, or none that could be read, the
  result is "not analyzed" instead of 100/100. In JSON, `score` is `null` and `grade` is empty.
- **A file that cannot be read removes the grade**, and the score is at most 99. The file is named.
- Exit codes are unchanged. Add `--require-complete` (or `require-complete: true` in `.pipeward.yml`) to
  fail the build in both cases.

### Added

- **AI agents in workflows (new family R8, 3 checks; 48 in total).** `agent-prompt-injection` reports a stranger's text that
  reaches Claude Code, Gemini CLI, Codex, Copilot, Qwen Code or a similar agent, `agent-open-trigger` an agent with a shell
  that anyone can start, and `agent-output-injection` a later step that runs or trusts what the agent wrote. The two
  injection checks start attack paths. Agents that refuse people without write access, or have a short tool list, rank lower.
- **Exploited vulnerabilities.** `known-vulnerable-action` says when CISA lists the CVE as exploited in the wild, which makes
  the finding CRITICAL, and gives the EPSS score. Both are part of the packaged snapshot, so a scan stays offline;
  `pipeward update` refreshes them.
- **GitHub's lockfile.** Actions pinned by `.github/workflows/actions.lock` are no longer reported as
  unpinned. Reusable workflow calls and container images still are, because the lockfile does not cover them.
- **`uses: $/...`**, GitHub's syntax for an action in the same repository, is followed like `./...`.
- `--require-complete`, and `require-complete` and `coverage` in the GitHub Action.
- **A full advisory list.** The packaged snapshot grew from 2 incidents to 76 records covering every published
  GitHub advisory for actions, including the March 2026 `trivy-action` compromise. The release build fails if the
  list is small or more than 45 days old.
- **Malicious commits.** A pin to a commit that attackers planted is CRITICAL and P0, whatever its comment says. Before,
  a pin to the tj-actions commit of March 2025 scored 100. The list has 192 commits from published incidents in 2025
  and 2026, and is also used for commits recorded in `actions.lock`.
- `known-vulnerable-action` also checks actions pinned to a commit, using the version in the trailing comment. A
  short one such as `# v45` is judged like the tag `v45`.
- Label names in a script, such as `join(github.event.issue.labels.*.name, ',')`, are reported as injection, but not
  as reachable by outsiders: setting a label needs triage access.
- `cache-mode: none` and `write-only` are understood: such a job restores no cache, so `cache-poisoning` is silent.
- Attack paths in JSON name the `job`, its `environment` and the `cloud_identities` it logs in to, so that another
  tool can continue the path. Permtrail 0.2.0 does, into the cluster and the AWS account.
- JSON has `coverage` and `files_unread`; SARIF has the same as run properties.
- A mistyped command gets a suggestion: `sacn` prints "did you mean 'scan'?".
- A browser demo (`space/`) that runs the released package on the visitor's own machine. Nothing is uploaded.
- Releases carry signed build provenance as a file.

### Changed

- Attack paths claim less. A token that can only write issues is no longer said to push code, and the Actions cache counts
  as writable for an outsider only where the workflow asks for it (`cache-mode: write`), as on GitHub since June 2026.
- The HTML report follows the system's light or dark setting, meets the WCAG AA contrast ratio, fits a phone,
  works with a keyboard and prints cleanly.
- An unreadable file is mentioned once on the console, not twice.

### Fixed

- **Fewer false pwn requests:** a privileged job gated on a trust-named output
  (`if: needs.gate.outputs.allowed == 'true'`) whose output comes from a step that asks
  GitHub for the user's rights (`getCollaboratorPermissionLevel`, or the
  `collaborators/<user>/permission` API) now counts as guarded ("permission check in job
  'gate'"). An output named for the opposite polarity (`is_external`), a check that appears
  only in a comment, or an output set by a different step is not treated as a guard.
- **Fewer false positives:** `if: false && …` is recognised as an unreachable job, like
  `if: false`.
- `uses: $/...` was reported as an unpinned third-party action.
- **Missed injection:** `${{ condition && github.head_ref }}` was treated as a yes/no value. GitHub returns the
  last operand, so the attacker's text reaches the shell. A field that is only read by the condition is no longer
  reported.
- **Missed injection:** the bracket form `github.event.issue['title']`, and a whole object written out with
  `toJSON(github.event.issue)` or `toJSON(github.event)`.
- **Missed pwn request:** a checkout of `github.event.pull_request.merge_commit_sha`.
- **Missed pwn request:** fork code downloaded as an archive with `curl`, `wget` or `gh api` and unpacked, and a
  `git checkout` whose commit comes from an `env:` variable.
- **Missed GitLab variable:** an unquoted `$CI_COMMIT_TITLE`. Quotes no longer count as protection in a line that
  is parsed twice, such as `eval "..."` or `sh -c "..."`.
- A short tag such as `v4` counts as vulnerable only when every release of that line is.
- `pipeward update` ignored the first affected version, and overwrote the notes on hijacked tags.
- The advisory link for `reviewdog/action-setup` pointed to the wrong record.
- Texts on caches and on where `actions/checkout` stores its token match GitHub's behaviour since June 2026.

### Security

- **The Action could run Python files from the checkout**, because `python -m pip` and `python -` look for modules in the
  current folder. It now runs isolated.
- **A report or a new baseline could overwrite another file** through a link that the project planted at its path, or as its
  folder. That is refused with exit code 2, and the Action stops there.
- A line with thousands of `${{`, `curl` or `wget` could stall a scan. The time now grows with the length of the file.
- `--ai` does not follow redirects, so your key stays with the provider you chose.
- The docs workflow gives write access only to the job that needs it.

## [0.2.0] — 2026-12-20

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

### Dynamic advisory data
- **`known-vulnerable-action` (R3):** flags a `uses:` action pinned to a
  version with a published GitHub security advisory or a known supply-chain
  compromise. This is the one data-driven check — its verdict tracks the threat
  landscape rather than the code.
- **`pipeward update`:** refreshes the advisory snapshot from the GitHub
  Advisory Database (ecosystem `actions`). The snapshot ships with each release,
  so scans stay fully offline; only `update` goes online. Curated incident
  entries (the tj-actions and reviewdog tag-repointing compromises of March
  2025) are preserved across refreshes.
- **`scan --advisory-db FILE`** points a scan at a refreshed snapshot.
- **`pipeward explain`** now prints authoritative OWASP CI/CD and CWE reference
  links (derived from each check's ids, so they stay current), and an optional
  **`--ai`** note from the AI provider of your choice — Anthropic, OpenAI,
  Google Gemini, OpenRouter, Azure OpenAI, or any OpenAI-compatible endpoint
  (Ollama, LM Studio, vLLM, Groq, Mistral…) — picked with `--ai-provider` /
  `--ai-model` or auto-detected from the usual API-key variable. Opt-in, online,
  clearly labelled, standard library only, HTTPS-only (plain HTTP only to
  localhost), model output sanitized, no repository content sent, and entirely
  separate from detection, scoring and gating.

### New checks (18; 45 in total)
- R3 `known-vulnerable-action` (see above).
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
- **Precision from a 9,162-repository hunt.** Hand-reviewing the
  highest-ranked results across 9,162 popular repositories (67,258
  workflow files) hardened precision into nineteen false-positive classes, all
  fixed with regression tests (`tests/test_hunt_regressions.py`): typed context
  fields (`head.repo.fork`, `head.sha`, ids, numbers, account and repository
  names) are no longer injection sources; URL fields (`clone_url`, `html_url`,
  `git_url`, `ssh_url`, `svn_url`) are not sources; a bare `toJSON()` value in
  `github-script` is inert; a checkout `ref:` that reads a payload the
  triggering event does not carry (e.g. `pull_request.*` under `issue_comment`)
  is not a PR-head checkout; `git fetch` of PR refs with no working-tree command
  in the job is not a checkout; guards inside `||` are judged per branch against
  the real triggers; `workflow_run.event == 'push'` is a guard; guarded jobs
  yield LOW-confidence, insider-only attack paths; label and `environment:`
  approval gates (also through `needs:`) lower confidence to MEDIUM; PR code
  checked out into a subdirectory that no later step uses is MEDIUM; a
  `if: false`/`${{ false }}` job is unreachable; interpolations inside a quoted
  heredoc body are inert; an expression whose whole value is a comparison,
  boolean or literal-only ternary is not a source; a `workflow_run` trigger
  whose named upstream workflows are all in-repo and untrusted-trigger-free is
  demoted to trusted; `github.event.head_commit.*`/`commits` (a `push`-only
  payload) is not reachable through a job's other untrusted triggers;
  `github.event.workflow_run.pull_requests` is empty for fork PRs, so it is not
  outsider-controllable; `workflow_run.head_branch` is pinned (not
  injectable) when the `workflow_run` has an exact `branches:` filter; and
  `pull_request_review` / `pull_request_review_comment` are no longer treated as
  privileged, because GitHub gives fork PRs a read-only token and no secrets on
  them. On the
  30-project corpus this moved P0 from 70 to 67.
- **Genuine findings under private disclosure.** The same wider hunt surfaced a
  small number of genuine, outsider-exploitable expression-injection findings in
  third-party projects. Following responsible disclosure, they go
  privately to the affected maintainers first and are not named in this
  project's docs until fixed or 90 days pass.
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

Found by running Pipeward on 1,041 real pipeline files (each has a regression
test in `tests/test_realworld_regressions.py`):

- **Discovery.** `.gitignore` negation (`!pattern`), last-match-wins and
  "no re-inclusion under an excluded directory" are now honoured; canonical
  CI locations (`.github/workflows`, `.gitlab-ci.yml`, `Jenkinsfile`,
  `azure-pipelines*.yml`, …) are never hidden by `.gitignore`.
- **GitLab `include: local:`** files are now scanned, including globs and
  nested includes, and inherit the including file's merge-request workflow
  rules. Paths with `..` or variables are skipped; at most 150 are followed.
- **Azure Pipelines** files outside the default names (e.g. `.pipelines/`,
  `.azuredevops/`, `eng/pipelines/`) are found by a content check;
  `pool: server` and Microsoft-hosted pools are not "self-hosted".
- **Duplicate YAML keys** no longer abort the parse: the last value wins, as
  on GitHub, with a note in the report. Multiple `<<:` merge keys are folded.
- `pwn-request`: a PR ref mentioned in a `run:` script only counts when the
  same command fetches or checks out code.
- `artifact-poisoning`: downloads to `runner.temp` or `/tmp` are LOW
  confidence, and artifact attack paths need an attacker-controlled upstream
  (`pull_request`, or `pull_request_target` with a PR-head checkout before
  the upload).
- `secret-echoed`: `echo` piped or redirected into a file or command (not the
  log) is no longer flagged; `>> /dev/stdout` and `| tee` still are.
- `plaintext-secret`: PEM private keys are always flagged; identifier-like
  keys (`*_ID`, `*_NAME`, `GODEBUG`, …) and multi-line values are not.
- Container images written with `$VAR` are resolved from the file's own
  variables before pinning checks; unresolved images are not flagged.
- Taint: `dorny/paths-filter` `*_files` outputs are tainted; shell values
  inside `[[ ]]` are not treated as command injection.
- Corroboration (two rules on one job bumping each other) now needs at least
  one code-execution foothold, so exposure-only findings cannot reach P0
  together.
- `pipeward explain` now prints how to fix each check.

### Security hardening
Pipeward scans pull requests, so the input is attacker-controlled:

- **Output injection.** Every string from a scanned file is sanitized:
  C0/C1 control characters, ANSI escapes, zero-width and bidi-override
  characters are escaped in all formats and on the console. Markdown output
  escapes HTML, links, images and table syntax; GitHub annotations cannot
  smuggle workflow commands.
- **Denial of service.** Evidence is capped at 300 characters and exact
  duplicate findings are merged, which removed a quadratic slowdown on very
  long lines (a 20,000-expression line now scans in linear time).
- **File system.** Symlinked config files are refused, and config `out:` /
  `baseline:` paths must stay inside the config file's directory.
- **GitHub Action.** New `config` input; `config: none` ignores any
  `.pipeward.yml` a pull request could add or change.
- **Supply chain.** The Docker base image is pinned by digest and updated by
  Dependabot; CI runs bandit and pip-audit on every commit.
- A test proves a scan never spawns a process or opens a socket.

### Quality
- 559 tests (unit, plus end-to-end tests that drive the CLI, the Action
  script, the pre-commit hook and the GitLab template), 97% coverage. CI enforces a 90% coverage floor, tests on
  Windows, smoke-tests the Action, and requires a 100/100 self-scan.
- Validated on 1,041 real pipeline files from 30 projects across all six CI
  systems, pinned to exact commits and reproducible with
  `scripts/realworld_eval.py` (see `docs/benchmarks/evaluation.md`).
- Real screenshots of every output, regenerated by
  `scripts/make_screenshots.py`, and a proof page (`docs/proof.md`) mapping
  each claim to its test.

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

## [0.1.0] — 2026-07-19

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

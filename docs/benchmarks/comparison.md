# Pipeward vs. the landscape

An honest positioning of Pipeward 0.3.0 against existing research and tools,
last revised December 2026. Several excellent tools cover parts of this space,
and running more than one is a legitimate strategy. A 2026 comparative study of
nine GitHub Actions scanners
([arXiv:2601.14455](https://arxiv.org/html/2601.14455)) found that *no single
scanner covers all identified weakness categories* and recommended layering
complementary tools.

## The research base

- **ARGUS** ([USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/muralee))
  introduced staged static taint analysis for GitHub workflows *and* the
  actions they call. It evaluated 2.7M workflows and found 4,307 injectable
  ones. That supports the premise Pipeward is built on: untrusted context
  reaching a shell is the dominant, findable class of pipeline vulnerability.
  ARGUS goes deeper on GitHub by analyzing action source code. Pipeward
  trades that depth for multi-platform breadth, determinism and a CI-gate
  workflow.
- **"Unpacking Security Scanners for GitHub Actions Workflows"**
  ([arXiv:2601.14455](https://arxiv.org/html/2601.14455)) identifies the
  weakness categories that matter: unpinned dependencies, excessive
  permissions, injection, secrets exposure and artifact integrity. Pipeward
  covers all five. The study also documents very different false-positive
  philosophies, for example 125 vs. 3,620 artifact-integrity findings on the
  same corpus. Pipeward addresses that structurally: confidence bands,
  hygiene demotion, LOW confidence capped at P3, guard-aware reachability, and
  only *cross-run* artifact downloads counting as poisoning.

## Tool-by-tool

| | Pipeward 0.3 | [zizmor](https://docs.zizmor.sh/audits/) | [CodeQL for Actions](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-queries/actions-built-in-queries) | [poutine](https://github.com/boostsecurityio/poutine) | actionlint |
|---|---|---|---|---|---|
| Platforms | GitHub, GitLab, Jenkins, Azure Pipelines, Forgejo/Gitea | GitHub | GitHub | GitHub, GitLab, Azure, Tekton | GitHub |
| Context-aware ranking | **trigger escalation + guards + `needs:` propagation** | persona levels | query severity | severity | n/a |
| Injection taint | direct + **indirect** (env, `$GITHUB_ENV`/`OUTPUT`, step/job outputs, tainted action outputs) | direct, some indirect | full data-flow (deepest) | direct | partial |
| AI agents in workflows | **prompt, open trigger and output, with attack paths** | not in its audit list (December 2026) | no built-in query found | not checked | no |
| Cross-file analysis | local reusable workflows + composite actions, `workflow_run` artifact chains | limited | yes, including called actions | limited | no |
| Attack paths (entry → capability) | **yes, in every format incl. SARIF `codeFlows`** | no | path explanations per alert | no | no |
| Score and grade | 0–100 per file, weakest-link repo score, A–F | no | no | no | no |
| Autofix | verified by re-scan (3 checks) | yes (several audits) | Copilot Autofix (cloud) | no | no |
| Baselines | fingerprint file | no (ignore config) | alert state in GitHub | no | no |
| Outputs | JSON, HTML, SARIF, Markdown, GitHub annotations, GitLab Code Quality | JSON, SARIF, annotations | SARIF (GitHub UI) | JSON, SARIF | text |
| Offline | always | default, with optional online audits | runs in GitHub | yes | yes |
| Distribution | pip, GitHub Action, pre-commit, Docker, GitLab template | pip, cargo, Action, pre-commit, Docker | GitHub-native | Go binary, Action, Docker | binary |

## What Pipeward does that others don't

1. **One normalized model across five CI systems.** Every check is written
   once. Adding a platform means adding a parser; adding a check means adding
   one function that then applies to every platform able to express the
   construct.
2. **Attack paths, not just findings.** Paths link a foothold to what it
   reaches (secrets, write token, OIDC, self-hosted runner, cache, publish),
   across files. They know that fork PRs under plain `pull_request` get no
   secrets, and they are emitted as SARIF `codeFlows`.
3. **Context as the ranking backbone.** Trigger escalation, `if:` event
   filters, fork, maintainer and actor guards, and `needs:` propagation all
   feed one deterministic model, with an executable truth table. P0 is
   reserved for findings an attacker can reach.
4. **Current with the 2026 platform.** Pipeward knows which `actions/checkout`
   versions block fork checkout by default, flags `allow-unsafe-pr-checkout`,
   still ranks unprotected paths fully (`issue_comment`, `gh pr checkout`,
   `refs/pull/*` fetches), and points to the December 2026
   `pull_request_target` event-policy requirement.
5. **AI agents as a data flow.** Pipeward follows a stranger's text into an
   agent and the agent's answer out into later steps, and reads the settings of
   the common agent actions to judge who can start it and what it may do. A
   [2026 study](https://arxiv.org/abs/2605.07135) confirmed 496 exploitable
   cases of this kind in 13,392 workflows; the four existing scanners it tried
   each covered at most 78, and none covered the cases where a later step trusts
   the agent's output. The study's own tool, TaintAWI, and smaller tools
   such as `ci-agent-audit` work on the same problem; Pipeward was not part of
   that study and has not been run on its dataset.
6. **Adoption tooling in one package:** config file, per-check disable,
   suppressions that are never silent, line-independent baselines, verified
   autofix, `fix --check`, per-file scores and grades, a self-contained HTML
   report.

## What others do that Pipeward doesn't (yet)

- **CodeQL** does full inter-procedural data flow, including into the source
  of called JavaScript actions, and integrates with Copilot Autofix. For
  GitHub-only repositories on GitHub Advanced Security it is the deepest
  option. Pipeward complements it with other platforms, ranking, attack
  paths and offline runs.
- **zizmor** has more GitHub-specific audits (42 as of late 2026), including
  online ones (known-vulnerable actions, impostor commits, stale refs), and
  autofix for more of them.
- **poutine** matches a database of known-vulnerable components on several
  platforms. Pipeward has an offline list too, but only for GitHub Actions.
- **ARGUS** analyzes the source of called actions.
- **actionlint** is a complete workflow linter (syntax, shellcheck,
  runner labels). Pipeward is not a linter.

These gaps are tracked in the [roadmap](../research-notes/roadmap.md) where
they fit Pipeward's offline-first design.

## Checks credited to prior art

| Pipeward check | Prior art |
|---|---|
| `credential-persistence` | zizmor *artipacked* |
| `artifact-poisoning` | the documented artifact-poisoning attack class; zizmor, poutine, CodeQL |
| `env-injection` | zizmor *github-env* |
| `secrets-inherit`, `overprovisioned-secrets`, `unredacted-secrets` | zizmor *secrets-inherit*, *overprovisioned-secrets*, *unredacted-secrets* |
| `unsecure-commands` | zizmor *insecure-commands* |
| `cache-poisoning` | zizmor *cache-poisoning*; Adnan Khan's cache-poisoning research |
| `unsound-condition`, `unsound-contains`, `spoofable-bot-check` | zizmor *unsound-condition*, *unsound-contains*, *bot-conditions* |
| `oidc-untrusted` | CodeQL and zizmor OIDC guidance |
| `agent-prompt-injection`, `agent-open-trigger`, `agent-output-injection` | [Wang et al. 2026](https://arxiv.org/abs/2605.07135) (the prompt-to-agent and prompt-to-script patterns); [Adnan Khan's Cline research](https://adnanthekhan.com/posts/clinejection/) |
| `indirect-injection` (outputs and env taint) | ARGUS; CodeQL Actions data flow |
| `include-remote`, `unpinned-library`, `unpinned-repository-resource` | GitLab, Jenkins and Azure hardening guides |
| Baselines, SARIF `partialFingerprints` | standard practice in Semgrep, CodeQL and others |

## Sources

- [zizmor audits](https://docs.zizmor.sh/audits/) · [release notes](https://docs.zizmor.sh/release-notes/)
- [CodeQL Actions queries](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-queries/actions-built-in-queries) · [GA announcement](https://github.blog/changelog/2025-04-22-github-actions-workflow-security-analysis-with-codeql-is-now-generally-available)
- [ARGUS (USENIX Security 2023)](https://www.usenix.org/conference/usenixsecurity23/presentation/muralee)
- [Unpacking Security Scanners for GitHub Actions Workflows (arXiv:2601.14455)](https://arxiv.org/html/2601.14455)
- [poutine](https://github.com/boostsecurityio/poutine)
- [Wiz: the pwn request reckoning](https://www.wiz.io/blog/github-actions-security-pwn-request-reckoning)

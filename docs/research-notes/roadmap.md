# Vision

**Pipeward is a pipeline-security gate**: a static analyzer that catches the
CI/CD misconfigurations behind real pipeline compromises — untrusted code
executing in privileged contexts, expression injection, mutable supply-chain
references, over-broad tokens, exposed secrets — and prioritizes them by
whether attacker-controlled input can actually reach them.

## Who it's for

- **Platform / security engineers** gating merges on pipeline hygiene across
  many repositories.
- **Teams hardening CI after an incident or audit**, who need traceable
  findings with concrete remediations, not a wall of lint.

## What makes it worth building

Trigger-context reasoning. A YAML linter flags a `curl | bash` everywhere it
appears; Pipeward knows the one inside a `pull_request_target` job that
checks out PR code is a different class of problem, and escalates it. Risk is
contextual, not per-line — that judgment is encoded in the risk model, the
priority function, and the score.

## Non-goals

- **Not a general YAML linter.** Style, schema completeness, and syntax
  nits belong elsewhere.
- **Not SAST for application code.** Pipeward reads pipeline definitions,
  not the code the pipeline builds.
- **Not a whole-repo secrets scanner.** R5 covers secrets *in pipeline
  files and pipeline context* only; dedicated secret scanners cover the rest
  of the tree.
- **Not a runtime monitor.** Static, pre-merge analysis only.

## Shipped in 0.3.0

- **GitHub's lockfile:** actions pinned by `.github/workflows/actions.lock` count as pinned, and
  `uses: $/...` is followed like a local action.
- **Honest coverage:** a scan that read nothing is "not analyzed", and unread files are named.
  `--require-complete` turns both into a failure.
- **Accessible reports** in light, dark and print, and a browser demo.

## Shipped in 0.2.0

- **Platforms:** Azure Pipelines and Forgejo/Gitea Actions; GitHub composite
  actions (`action.yml`).
- **Cross-file analysis:** local reusable workflows and composite actions
  are linked, taint flows into their inputs, and `workflow_run` artifact
  chains are followed.
- **Indirect taint:** through `env:`, `$GITHUB_ENV`/`$GITHUB_OUTPUT`, step
  and job outputs, and known tainted action outputs.
- **Attack paths:** entry → foothold → capability, in every output format.
- **Guard-aware reachability:** `if:` event filters, fork, maintainer and
  actor guards, and `needs:` propagation.
- **R7 unsound conditions** and 17 new checks in total (44 overall),
  including OIDC, cache poisoning, debug logging, overprovisioned and
  unredacted secrets, GitLab includes, Jenkins libraries and Azure resources.
- **Adoption:** `.pipeward.yml`, per-check disable, line-independent
  baselines, verified autofix (`fix`, `fix --check`), `explain`, per-file
  scores and A–F grades.
- **Distribution:** GitHub Action, pre-commit hook, Docker image, GitLab CI
  template, GitHub annotations and GitLab Code Quality output, PyPI Trusted
  Publishing.

## Roadmap (demand-driven)

1. **Opt-in online mode:** resolve action tags to SHAs, flag known-compromised
   versions and impostor commits, and follow *remote* reusable workflows and
   composite actions. The default stays offline.
2. **Autofix for pinning:** with online mode, rewrite `@v4` to
   `@<sha> # v4.x.y`.
3. **More platforms** behind the same model: CircleCI, Buildkite, Bitbucket
   Pipelines, Tekton.
4. **Org-wide scanning:** scan many repositories and roll the results up into
   one report.
5. **Reviewed suppression files** (VEX-style, with owner and expiry) for
   organization-level acceptance, on top of inline suppressions and
   baselines.
6. **A fresh head-to-head evaluation** against zizmor, CodeQL and poutine on
   the 30-project dataset.
7. **AI agents, further:** access checks computed by a dispatcher script, GitHub
   Agentic Workflows, and agents on GitLab, Jenkins and Azure.

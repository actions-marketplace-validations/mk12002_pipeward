# Pipeward

**Static security analyzer for CI/CD pipelines: GitHub Actions, GitLab CI, Jenkins, Azure Pipelines and Forgejo/Gitea Actions.**

CI/CD pipelines hold repository secrets, carry write-capable tokens, and routinely run code from untrusted pull requests. One misconfiguration turns that combination into a full repository compromise. Pipeward finds those misconfigurations statically. Unlike a linter, it ranks each finding by whether an attacker can actually reach the job, and it shows the **attack path** from the outsider's action to the secrets, tokens or runners they would get.

![Pipeward HTML report: grade, priorities and attack-path chains](images/screenshots/report-overview.png)

*Real output for a demo repository with pipelines on four CI systems. Every
claim on this site maps to a test or a screenshot on the [proof page](proof.md).*

![Architecture](images/architecture.svg)

## Why Pipeward

- **Five CI systems, one model.** Every check is written once against a normalized pipeline model.
- **Context is the ranking backbone.** Trigger escalation, `if:` event filters, fork and maintainer guards, and `needs:` propagation decide reachability. P0 is reserved for criticals an attacker can reach.
- **Attack paths across files.** Taint follows values through `env:`, outputs, reusable workflows, composite actions and `workflow_run` artifact chains.
- **Built for adoption.** Config file, baselines, suppressions that are never silent, verified autofix, per-file scores and an A–F grade.
- **Integrates everywhere.** GitHub Action, pre-commit, Docker, GitLab template. Outputs: SARIF 2.1.0, JSON, HTML, Markdown, GitHub annotations and GitLab Code Quality.
- **Static, offline, deterministic.** Never runs your pipeline, never touches the network at scan time, and gives byte-identical output for the same input.

## 30-second start

```bash
pip install pipeward      # or, from a checkout: pip install -e .
pipeward scan . --fail-on P0
pipeward fix .          # preview verified autofixes
```

See [Installation](installation.md), [Integrations](integrations.md), the [CLI Reference](cli.md) and [Configuration](configuration.md).

## The detection rules

| Rule | Catches |
|---|---|
| R1 | Dangerous triggers: pwn requests, unsafe checkout opt-ins, cross-run artifact poisoning, self-hosted runners on PRs |
| R2 | Injection: direct and indirect (taint through env and outputs), reusable inputs, GitLab variables, Groovy, Azure macros |
| R3 | Supply chain: unpinned actions and images, remote GitLab includes, Jenkins libraries, Azure repository resources |
| R4 | Token permissions: missing, write-all, broad write, OIDC reachable from outsiders, `secrets: inherit` |
| R5 | Secret exposure: echoed, argv, untrusted-reachable, the whole secrets context, unredacted JSON secrets, debug logging, hardcoded |
| R6 | Step integrity: `curl \| bash`, unverified downloads, cache poisoning of release jobs, insecure commands |
| R7 | Unsound conditions: always-true `if:`, spoofable bot checks, substring `contains()` |
| R8 | AI agents: a stranger's text reaching the agent, agents anyone can start, output that a later step runs or trusts |

48 checks in total. See [Detection Rules](architecture/detection-rules.md) and [Attack paths](architecture/attack-paths.md).

## Proven on real pipelines

Version 0.3.0 was run against **1,041 pipeline files from 30 well-known projects on all six CI systems**, pinned to exact commits: pytorch, react, next.js, grafana, node, vscode, dotnet/runtime, gitlab-runner, GNOME, mesa, Forgejo and more. It took 14 s in total with zero crashes, and every attack path it reported was reviewed by hand. The run found 15 problems in Pipeward itself (coverage gaps and false positives), all fixed with regression tests. See [Real-world Evaluation](benchmarks/evaluation.md), [Comparison](benchmarks/comparison.md) and the [proof page](proof.md).

Created and maintained by [Mohit Kumar](https://github.com/mk12002) (ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)).

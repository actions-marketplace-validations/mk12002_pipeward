# Pipeward

**Static security analyzer for CI/CD pipelines: GitHub Actions, GitLab CI, Jenkins, Azure Pipelines and Forgejo/Gitea Actions.**

CI/CD pipelines hold repository secrets, carry write-capable tokens, and routinely run code from untrusted pull requests. One misconfiguration turns that combination into a full repository compromise. Pipeward finds those misconfigurations statically. Unlike a linter, it ranks each finding by whether an attacker can actually reach the job, and it shows the **attack path** from the outsider's action to the secrets, tokens or runners they would get.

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

44 checks in total. See [Detection Rules](architecture/detection-rules.md) and [Attack paths](architecture/attack-paths.md).

## Proven on real pipelines

Version 0.2.0 was run against **163 pipeline files from 11 well-known projects**, including home-assistant, node, cpython and fastapi. It finished in 1.9 s with zero crashes and found 5 attack paths that hold up on manual review. See [Real-world Evaluation](benchmarks/evaluation.md) and [Comparison](benchmarks/comparison.md).

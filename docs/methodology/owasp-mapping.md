# Pipeward ↔ OWASP Top 10 CI/CD Security Risks

Every Pipeward check maps to one risk in the **[OWASP Top 10 CI/CD Security
Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)**
(Krivelevich & Gil, 2022) and to a CWE. The mapping is part of the check
catalog in `src/pipeward/rules/catalog.py`. It appears in
`pipeward explain <check>`, and every SARIF rule carries it as tags, so code
scanning can filter by OWASP risk or CWE.

Each check has one *primary* risk. Many checks also touch a second risk; for
example, `pwn-request` is primarily Poisoned Pipeline Execution (SEC-4) but
also leads to credential exposure (SEC-6).

| OWASP CI/CD risk | What it means | Pipeward checks |
|---|---|---|
| **CICD-SEC-1** Insufficient Flow Control | Changes reach sensitive stages without adequate review or gating | R7 `unsound-condition`, `spoofable-bot-check`, `unsound-contains`: gates written in `if:` that do not gate; R8 `agent-open-trigger`: an agent with a shell that anyone can start. Pipeward is also the **enforcement mechanism** for this risk through `--fail-on` / `--fail-on-attack-path`. |
| **CICD-SEC-2** Inadequate Identity and Access Management | Identities that can be abused to act as the pipeline | R4 `oidc-untrusted`: an OIDC identity that mints cloud credentials, reachable by an outsider. |
| **CICD-SEC-3** Dependency Chain Abuse | Pulling in code you don't control or can't verify | R3 `known-vulnerable-action`, `unpinned-third-party`, `unpinned-first-party`, `image-mutable-latest`, `image-pinned-tag`, `include-remote`, `include-unpinned`, `unpinned-library`, `unpinned-repository-resource` |
| **CICD-SEC-4** Poisoned Pipeline Execution (PPE) | Attacker-controlled code or text runs in the pipeline | R1 `pwn-request`, `unsafe-checkout-opt-in`, `dangerous-trigger`, `mr-untrusted-context`, `pr-context-credentials`; R2 `expression-injection`, `indirect-injection`, `input-injection`, `env-injection`, `script-injection`, `variable-injection`, `groovy-interpolation`, `macro-injection`; R8 `agent-prompt-injection`, `agent-output-injection` |
| **CICD-SEC-5** Insufficient Pipeline-Based Access Controls | A compromised step can do more than it should | R4 `missing-permissions`, `write-all`, `broad-write`. The **trigger-context escalation** model and the **attack-path capabilities** apply PBAC directly: they ask what a compromised job can reach. |
| **CICD-SEC-6** Insufficient Credential Hygiene | Secrets exposed, over-shared or long-lived | R1 `credential-persistence`; R4 `secrets-inherit`; R5 `secret-echoed`, `secret-cli-arg`, `secret-untrusted-context`, `overprovisioned-secrets`, `unredacted-secrets`, `plaintext-secret` |
| **CICD-SEC-7** Insecure System Configuration | Dangerous platform or runner settings | R1 `self-hosted-pr`; R6 `unsecure-commands`; R0 `parse-error` (a broken pipeline that silently does not run) |
| **CICD-SEC-8** Ungoverned Usage of Third-Party Services | Unvetted external services connected to the SCM or CI | *Not detected.* This is an organizational control (app installations, OAuth grants) that pipeline files do not show. The `--trusted-actions` allowlist is a related governance knob for actions. |
| **CICD-SEC-9** Improper Artifact Integrity Validation | Trusting artifacts, caches or downloads that could be tampered with | R1 `artifact-poisoning`; R6 `curl-pipe-shell`, `unverified-download`, `cache-poisoning` |
| **CICD-SEC-10** Insufficient Logging and Visibility | Logging that hides or leaks what the pipeline did | R5 `debug-logging`: debug or trace logging committed to the pipeline, which dumps environment and secrets-adjacent data into logs. |

## Coverage summary

Pipeward has **detection coverage for 9 of the 10** OWASP CI/CD risks
(SEC-1 to SEC-7, SEC-9, SEC-10). For SEC-1 it is also the enforcement gate.
It does **not** cover SEC-8, which is about third-party service governance
outside pipeline files. SEC-10 coverage is limited to committed logging
configuration; runtime log retention and monitoring are outside a static
scanner's reach.

## Why this mapping matters

- **For adopters:** a security team can place Pipeward in a framework it
  already uses, and see which risks it does and does not address.
- **For triage:** SARIF rule tags (`CICD-SEC-4`, `CWE-78`) let code scanning
  dashboards group findings by risk.
- **For contribution:** a new check must declare its OWASP risk and CWE in the
  catalog, and a test fails if any check is left undocumented.

> **Honesty note.** This maps Pipeward onto a published OWASP taxonomy. It
> does not claim endorsement by or affiliation with OWASP. The CICD-SEC
> identifiers and definitions are OWASP's; the mapping of checks is ours.

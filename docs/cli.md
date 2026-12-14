# CLI Reference

```text
portcullis scan [path]          scan a directory (default: cwd)
portcullis fix [path]           verified autofixes for GitHub-family workflows
portcullis explain NAME         explain a check kind (pwn-request) or a rule (R1)
portcullis rules list [--checks]
portcullis version              (or: portcullis --version)
```

## `portcullis scan`

| Option | Meaning |
|---|---|
| `--format LIST` | Comma-separated formats. `json`, `html`, `sarif`, `md`, `github` (workflow annotations, also printed to stdout), `gitlab` (Code Quality JSON), `all` (= `json,html,sarif,md`), `none` (no files; for hooks). Default `html`. |
| `--out DIR` | Output directory. Default `./portcullis-report`. |
| `--fail-on P0..P3` | Exit 1 if any active finding is at or above this priority. |
| `--fail-on-attack-path` | Exit 1 if any attack path is found. |
| `--platforms LIST` | Subset of `github,gitlab,jenkins,azure,forgejo,gitea`. Default: all. |
| `--exclude GLOB` | Skip repo-relative paths matching GLOB (`**` supported). Repeatable; adds to the config file's list. |
| `--disable RULE_OR_CHECK` | Turn off a rule (`R6`) or one check (`unverified-download`). Repeatable. |
| `--trusted-actions PREFIX` | Treat `uses:` references with this prefix as first-party (lower R3 urgency). Repeatable. |
| `--config FILE` / `--no-config` | Use a specific config file, or ignore `.portcullis.yml`. See [Configuration](configuration.md). |
| `--baseline FILE` | Findings whose fingerprint is in FILE are reported as baselined, never scored or gated. |
| `--write-baseline FILE` | Write every current finding to FILE as the accepted baseline. |
| `--quiet` | No console summary. |
| `-v`, `-vv` | Log at INFO or DEBUG to stderr. `-v` also shows the "linked:" notes about cross-file analysis. |

Precedence: command line, then the config file, then defaults. List options
(`--exclude`, `--disable`, `--trusted-actions`) are merged with the config
file's lists.

The console summary shows the score, grade, priority counts, attack paths and
the top finding:

```text
score: 0/100 (grade F) | P0:4 P1:3 P2:0 P3:0 | attack paths: 2
top finding: [P0/CRITICAL] R2 indirect-injection at .github/actions/notify/action.yml:9
top attack path: [CRITICAL] artifact poisoning: 'build.yml' -> 'deploy.yml' -> secrets
```

## `portcullis fix`

| Option | Meaning |
|---|---|
| *(none)* | Print a unified diff of the proposed fixes. Nothing is written. |
| `--write` | Apply the fixes in place. |
| `--check` | Write nothing. List fixable files and exit 1 if any fix is available (for CI and pre-commit). |
| `--unsafe` | Also apply fixes that can change behaviour (`missing-permissions` → `permissions: contents: read`). |
| `--exclude GLOB` | Skip matching paths. Repeatable. |

Fixable checks:

- `credential-persistence` → adds `persist-credentials: false`.
- `expression-injection` → moves the value to `env:` and references it as
  `"${NAME}"`, or `$env:NAME` for PowerShell. `github.head_ref` maps to the
  built-in `GITHUB_HEAD_REF`.
- `missing-permissions` (unsafe) → adds `permissions:` with `contents: read`.

Every fix is verified by re-scanning. It must remove its finding without
adding any other, or it is rolled back and listed as `needs manual fix:` on
stderr. Comments and formatting elsewhere in the file are kept.

## `portcullis explain`

```text
$ portcullis explain pwn-request
pwn-request  (R1 — Dangerous triggers)
  Privileged workflow checks out PR-head code
  platforms: GitHub, Forgejo, Gitea
  standards: CICD-SEC-4 · CWE-829
  ...
```

Shows the check's explanation, OWASP CI/CD and CWE mapping, whether it can be
autofixed, the rule's false-positive note, and the suppression comment.
`portcullis explain R2` lists every check in a rule.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed; nothing at or above the `--fail-on` threshold. For `fix --check`: nothing to fix. |
| `1` | The gate tripped (`--fail-on`, `--fail-on-attack-path`), or `fix --check` found fixes. |
| `2` | Usage or configuration error: bad path, unknown platform or format, invalid config or baseline file, unknown check for `explain`. |

## Examples

```bash
# HTML report for the current repository
portcullis scan .

# CI: SARIF + Markdown, block P0 findings and any attack path
portcullis scan . --format sarif,md --fail-on P0 --fail-on-attack-path

# GitHub annotations on the PR diff (prints ::error lines to stdout)
portcullis scan . --format github --fail-on P1

# GitLab merge-request Code Quality widget
portcullis scan . --format gitlab,html --out portcullis-report

# Only GitHub Actions; treat your org's actions as first-party
portcullis scan . --platforms github --trusted-actions myorg/

# Adopt on an existing repository: accept today's findings, gate on new ones
portcullis scan . --write-baseline .portcullis-baseline.json
portcullis scan . --baseline .portcullis-baseline.json --fail-on P2

# Preview, then apply, verified autofixes
portcullis fix .
portcullis fix . --write
```

## Suppressing a reviewed finding

Inline comments dismiss a finding without editing the tool. Every output
format still reports the suppression, so it is never silent:

```yaml
- uses: example-org/tool@v3   # portcullis: ignore[unpinned-third-party]  reviewed 2026-12
```

Use a check kind (`pwn-request`), a rule id (`R3`), a comma list, or a bare
`# portcullis: ignore` for everything on that line. Matching is
case-insensitive. Use `//` in Jenkinsfiles. Put the comment on the finding's
line or on the line above.

## Logging

Portcullis logs to **stderr**; stdout is reserved for report and machine
output. It is silent by default. `-v` raises the level to INFO and `-vv` to
DEBUG. Used as a library, importing Portcullis never configures logging for
the host application.

# Configuration, baselines and suppressions

Pipeward works with no configuration. This page covers the three ways to tune
it for a real repository:

- a **config file** for repository-wide policy;
- a **baseline**, to adopt the scanner on a repository that already has
  findings;
- **inline suppressions** for individual reviewed findings.

## `.pipeward.yml`

Pipeward looks for `.pipeward.yml` (or `.pipeward.yaml`) at the scan
root. `--config FILE` points to another file and `--no-config` ignores it.
Every key is optional:

```yaml
exclude:                         # repo-relative globs; ** and dir/ prefixes work
  - tests/fixtures/**
  - vendor/**
disable:                         # rule ids or check kinds, case-insensitive
  - R6
  - image-pinned-tag
platforms: [github, gitlab]      # default: all six
trusted-actions: [my-org/]       # treated as first-party for R3 pinning
fail-on: P1                      # gate threshold (CLI --fail-on overrides)
baseline: .pipeward-baseline.json   # relative to this file
format: [sarif, md]              # report formats (CLI --format overrides)
out: ./pipeward-report          # relative to this file
require-complete: true           # exit 1 if nothing was found or a file could not be read
```

Rules:

- **Precedence:** command line, then this file, then defaults. List options
  (`exclude`, `disable`, `trusted-actions`) are *merged* with the matching CLI
  flags. Scalar options (`fail-on`, `format`, `out`, `platforms`, `baseline`)
  are *replaced* by them.
- **Strict parsing:** an unknown key, a wrong type or an invalid `fail-on`
  stops the scan with exit code 2. A typo must never silently turn a policy
  off.
- **Paths in the file** (`baseline`, `out`) are relative to the config file,
  so a scan behaves the same from any working directory. They must stay inside
  the config file's directory: an absolute path or a `..` escape is a
  configuration error (exit 2), so a scanned repository cannot make Pipeward
  read or write elsewhere on your machine. On the command line, paths are
  relative to the working directory and may point anywhere.
- A **symlinked** `.pipeward.yml` is refused; pass `--config FILE` to use one.
- **Excluded files are not read at all.** Disabled checks are not run.

Pipeward's own [`.pipeward.yml`](https://github.com/mk12002/pipeward/blob/main/.pipeward.yml)
excludes its deliberately vulnerable fixtures and gates the rest of the
repository at `P3`, the strictest level.

!!! warning "The config file is part of the code under review"
    When Pipeward gates a pull request from the PR's own checkout, the PR
    author can edit `.pipeward.yml` and the baseline. Review changes to them
    like code (for example with `CODEOWNERS`). For a gate that PR content
    cannot weaken, run with `--no-config` and pass options on the command line
    (the GitHub Action's `config: none`).
    See the [threat model](threat-model/overview.md#configuration-is-attacker-editable).

## Baselines

A baseline lets you adopt Pipeward on a repository with existing findings
and still gate on **new** ones from day one:

```bash
pipeward scan . --write-baseline .pipeward-baseline.json   # accept today's findings
git add .pipeward-baseline.json
pipeward scan . --baseline .pipeward-baseline.json --fail-on P2
```

- The baseline holds each finding's **fingerprint**: a hash of rule, check,
  file, job, YAML key path and normalized evidence. Line numbers are
  deliberately left out, so moving code around does not resurrect accepted
  findings. Changing the flagged expression itself does create a new
  fingerprint, which is intended.
- Baselined findings are **still reported**, in their own section of every
  report, but they are not counted in the score or the gate.
- `--write-baseline` writes active and already-baselined findings, so running
  it again refreshes the file. Entries for findings that have been fixed
  simply stop matching.
- A `baseline:` path in the config file is relative to the config file. If
  that file does not exist yet, the scan runs without it. A missing
  `--baseline FILE` on the command line is an error.

The file is readable JSON, sorted for clean diffs:

```json
{
  "findings": [
    {"file": ".github/workflows/ci.yml", "fingerprint": "6b0f…", "job": "test",
     "kind": "unpinned-third-party", "rule_id": "R3"}
  ],
  "note": "Accepted findings: reported but not scored or gated. …",
  "tool": "pipeward 0.3.0",
  "version": 1
}
```

The same fingerprint is published as SARIF `partialFingerprints`, so GitHub
code scanning tracks findings across commits the same way.

## Inline suppressions

Use these for a single finding you have reviewed and accepted:

```yaml
- uses: example-org/tool@v3   # pipeward: ignore[unpinned-third-party]  vendored, reviewed 2026-12
```

- `ignore[<check>]` matches a check kind, `ignore[R3]` a whole rule, and
  `ignore[R2,secret-echoed]` a list. A bare `# pipeward: ignore` matches
  everything on that line. Matching is case-insensitive.
- Put the comment on the finding's line or on the line above it. Use `//` in
  Jenkinsfiles.
- Suppressions are **never silent**: every output lists what was suppressed,
  where, and by which comment.

## Which one to use

| Situation | Use |
|---|---|
| A whole directory is test data, vendored or generated | `exclude:` |
| A check doesn't fit your threat model (e.g. image digest pinning) | `disable:` |
| Your organization's actions should count as first-party | `trusted-actions:` |
| Adopting Pipeward on an existing repository | a baseline |
| One finding was reviewed and accepted | an inline suppression with a reason |

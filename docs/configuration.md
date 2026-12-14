# Configuration, baselines and suppressions

Portcullis works with no configuration. This page covers the three ways to tune
it for a real repository:

- a **config file** for repository-wide policy;
- a **baseline**, to adopt the scanner on a repository that already has
  findings;
- **inline suppressions** for individual reviewed findings.

## `.portcullis.yml`

Portcullis looks for `.portcullis.yml` (or `.portcullis.yaml`) at the scan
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
baseline: .portcullis-baseline.json   # relative to this file
format: [sarif, md]              # report formats (CLI --format overrides)
out: ./portcullis-report          # relative to this file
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
  so a scan behaves the same from any working directory. On the command line
  they are relative to the working directory.
- **Excluded files are not read at all.** Disabled checks are not run.

Portcullis's own [`.portcullis.yml`](https://github.com/mk12002/Portcullis/blob/main/.portcullis.yml)
excludes its deliberately vulnerable fixtures and gates the rest of the
repository at `P3`, the strictest level.

!!! warning "The config file is part of the code under review"
    When Portcullis gates a pull request from the PR's own checkout, the PR
    author can edit `.portcullis.yml` and the baseline. Review changes to them
    like code (for example with `CODEOWNERS`). For a gate that PR content
    cannot weaken, run with `--no-config` and pass options on the command line.
    See the [threat model](threat-model/overview.md#configuration-is-attacker-editable).

## Baselines

A baseline lets you adopt Portcullis on a repository with existing findings
and still gate on **new** ones from day one:

```bash
portcullis scan . --write-baseline .portcullis-baseline.json   # accept today's findings
git add .portcullis-baseline.json
portcullis scan . --baseline .portcullis-baseline.json --fail-on P2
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
  "tool": "portcullis 0.2.0",
  "version": 1
}
```

The same fingerprint is published as SARIF `partialFingerprints`, so GitHub
code scanning tracks findings across commits the same way.

## Inline suppressions

Use these for a single finding you have reviewed and accepted:

```yaml
- uses: example-org/tool@v3   # portcullis: ignore[unpinned-third-party]  vendored, reviewed 2026-12
```

- `ignore[<check>]` matches a check kind, `ignore[R3]` a whole rule, and
  `ignore[R2,secret-echoed]` a list. A bare `# portcullis: ignore` matches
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
| Adopting Portcullis on an existing repository | a baseline |
| One finding was reviewed and accepted | an inline suppression with a reason |

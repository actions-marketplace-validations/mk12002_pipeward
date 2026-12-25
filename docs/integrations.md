# Integrations

Pipeward is one CLI, so it runs in any CI system. These integrations set it
up with the platform's native feedback: PR annotations, code scanning,
merge-request widgets and commit hooks.

## GitHub Action

```yaml
name: pipeline-security
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  pipeward:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only needed for SARIF upload (the default)
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: mk12002/pipeward@<sha> # v0.3.0
        with:
          fail-on: P0
          fail-on-attack-path: "true"
```

On every run the action:

1. installs Pipeward from the action's own source, or from PyPI when
   `version:` is set;
2. scans and writes JSON, SARIF, Markdown and annotations (plus `format:`);
3. **annotates the PR diff** with `::error` / `::warning` / `::notice` lines;
4. writes the Markdown report to the **job summary**;
5. **uploads SARIF** to code scanning (category `pipeward`), so findings
   appear in the Security tab with OWASP and CWE tags, and attack paths
   appear as code flows;
6. fails the job if the gate tripped. This happens after the upload, so
   results are always visible.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan |
| `fail-on` | `P0` | Fail at or above this priority; empty never fails on findings |
| `fail-on-attack-path` | `false` | Fail if any attack path is found |
| `require-complete` | `false` | Fail if no pipeline file was found or one could not be read |
| `format` | `html` | Extra formats (comma list) |
| `out` | `pipeward-report` | Report directory |
| `upload-sarif` | `true` | Upload SARIF to code scanning |
| `config` | *(empty)* | Config file to use instead of the repository's `.pipeward.yml`, or `none` to ignore it |
| `version` | *(empty)* | Install this `pipeward` version from PyPI instead |

| Output | Meaning |
|---|---|
| `score`, `grade` | Repository score (weakest file) and letter grade; empty if nothing was analyzed |
| `coverage` | `complete`, `partial` or `none` |
| `findings`, `attack-paths` | Counts |
| `sarif` | Path of the SARIF file |

Pin the action to a commit SHA: tags are mutable, and Pipeward would flag a
tag pin itself. The action follows its own rules. Inputs reach the shell only
through `env:`, every action it uses is SHA-pinned, and Pipeward's CI scans
`action.yml` and smoke-tests it on every change.

The repository's `.pipeward.yml` is used if present. On a pull request the PR
author controls that file and could disable checks in it. For a strict gate on
untrusted PRs, set `config: none`, or point `config:` at a file checked out
from the base branch. An end-to-end test proves the difference: a PR config
that disables every rule silences the default gate, and `config: none`
restores it. See the
[threat model](threat-model/overview.md#configuration-is-attacker-editable).

## GitLab CI

Include the template, or copy its job:

```yaml
include:
  - remote: https://raw.githubusercontent.com/mk12002/pipeward/<sha>/templates/gitlab/pipeward.gitlab-ci.yml
```

Pipeward itself flags `include: remote` (`include-remote`, HIGH) because
the URL's content can change under you. Pin the URL to a commit SHA as shown,
or copy the job into your repository.

The job writes `gl-code-quality-report.json` as a `codequality` report, so
findings appear in the **merge-request Code Quality widget** on every GitLab
tier. The HTML, Markdown and JSON reports are kept as artifacts. Set
`PIPEWARD_FAIL_ON` to change the gate.

## pre-commit

```yaml
repos:
  - repo: https://github.com/mk12002/pipeward
    rev: <tag or sha>
    hooks:
      - id: pipeward
```

The hook runs only when a pipeline file or `.pipeward.yml` changes. It runs
`pipeward scan . --format none --fail-on P1` and writes no report files. To
keep autofixable issues out of commits, add a local hook that runs
`pipeward fix . --check`.

## Docker

```bash
# Pull the published image (no build needed):
docker run --rm -v "$PWD:/repo" ghcr.io/mk12002/pipeward:latest scan . --format md --out /tmp/r

# Or build it yourself:
docker build -t pipeward .
docker run --rm -v "$PWD:/repo" pipeward scan . --format md --out /tmp/r
docker run --rm -v "$PWD:/repo" pipeward fix .
```

The image runs as an unprivileged user (uid 10001) with `/repo` as its
working directory. The release workflow publishes `ghcr.io/mk12002/pipeward`
tagged with the version and `latest` on every tagged release.

## Keeping the advisory data fresh

The `known-vulnerable-action` check reads an advisory snapshot that ships with
each release, so scans are offline. Refresh it on demand:

```bash
pipeward update                         # fetch the latest, written to your user data dir
pipeward scan . --advisory-db ~/.local/share/pipeward/action_advisories.json
```

For always-current data without any manual step, let Dependabot or Renovate
keep Pipeward itself up to date: each Pipeward release ships a newer snapshot,
and new detection rules arrive the same way. `pipeward update` is for when you
want the newest advisories between Pipeward releases.

## Azure Pipelines, Jenkins and others

```bash
python -m pip install pipeward
pipeward scan . --format sarif,html --out pipeward-report --fail-on P0
```

Publish `pipeward-report/` as a build artifact. SARIF works with the Azure
DevOps SARIF viewer extension and most code-scanning platforms. The exit code
is the gate: `0` passes, `1` means the gate tripped, `2` is a usage or
configuration error.

## Python

```python
from pathlib import Path
from pipeward.core.engine import scan
from pipeward.emitters import emit_sarif

report = scan(Path("."))
print(report.score, report.grade, len(report.attack_paths))
Path("pipeward.sarif").write_text(emit_sarif(report), encoding="utf-8")
```

See [Python API](api.md).

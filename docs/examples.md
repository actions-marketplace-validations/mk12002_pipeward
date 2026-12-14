# Examples

Runnable examples live in the [`examples/`](https://github.com/mk12002/Portcullis/tree/main/examples)
folder.

## Scan a vulnerable repo

```bash
portcullis scan examples/vulnerable-repo --format all --out ./demo-report
```

`examples/vulnerable-repo` contains an inert-but-vulnerable workflow (a
pwn-request plus expression injection). Expect 0/100 (grade F), P0 findings and an attack path.
Open `demo-report/report.html`.

## Scan a secure repo

```bash
portcullis scan examples/clean-repo
```

The same task done right — SHA-pinned, least-privilege, untrusted input routed
through `env:`. Scores 100/100 (grade A).

## Programmatic use

```bash
python examples/python_api.py examples/vulnerable-repo
```

See the [Python API](api.md) page.

## Fix it automatically

```bash
portcullis fix examples/vulnerable-repo          # show the diff
portcullis fix examples/vulnerable-repo --check  # exit 1: fixes are available
```

The fixer moves the PR title into `env:` and adds `persist-credentials: false`.
Each change is verified by re-scanning. The `pull_request_target` design flaw
itself needs a human, so it stays reported.

## Attack paths across files

```bash
portcullis scan tests/fixtures/chain --no-config --format html --out ./chain-report
```

The `chain` fixture shows two cross-file paths:

- a `pull_request_target` workflow passes the PR title to a local reusable
  workflow, which injects it into a shell in a job with a write token and
  OIDC;
- a `pull_request` build uploads an artifact that a `workflow_run` deploy job
  downloads and runs next to a deploy secret.

## Add Portcullis as a CI gate

[`examples/portcullis-gate.yml`](https://github.com/mk12002/Portcullis/blob/main/examples/portcullis-gate.yml)
is a copy-paste workflow that uses the Portcullis GitHub Action. It annotates
the PR, writes a job summary, uploads SARIF, and fails on any P0 finding or
attack path. For GitLab, pre-commit and Docker, see
[Integrations](integrations.md).

## The inert-example rule

Every vulnerable example is **vulnerable-looking, harmless-acting**: `echo`
payloads, `example.com` URLs, obviously-fake secret strings. They demonstrate
the vulnerability classes without shipping working attacks.

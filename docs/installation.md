# Installation

Pipeward requires **Python 3.11+** and has a single runtime dependency
(`ruamel.yaml`).

## From a checkout

```bash
git clone https://github.com/mk12002/pipeward
cd pipeward
pip install -e .            # editable install, exposes the `pipeward` command
pipeward --version          # or: python -m pipeward --version
```

## From PyPI

```bash
pip install pipeward        # available once the first release is published
pipeward --version
```

The command and the package have the same short name. If the `pipeward`
script is not on your `PATH` (for example after a `--user` install on
Windows), `python -m pipeward` works everywhere.

## Without installing Python

- **GitHub Action:** `uses: mk12002/pipeward@<sha>`. See [Integrations](integrations.md).
- **Docker:** `docker build -t pipeward .`, then
  `docker run --rm -v "$PWD:/repo" pipeward scan .`
- **pre-commit:** add the `pipeward` hook from this repository.

## Development install

```bash
pip install -e ".[dev]"    # adds pytest, ruff, mypy, jsonschema
pip install -e ".[docs]"   # adds mkdocs + mkdocs-material for the docs site
```

Run the checks:

```bash
pytest --cov=pipeward    # 777 tests, coverage gate 90% in CI
ruff check . && ruff format --check .
mypy src/pipeward
pipeward scan .          # dogfood: the repository must scan 100/100
```

## Verify it works

```bash
pipeward scan examples/vulnerable-repo --format all --out ./demo-report
# -> 0/100 (grade F), P0 findings and an attack path; open demo-report/report.html
pipeward scan examples/clean-repo
# -> 100/100 (grade A)
pipeward fix examples/vulnerable-repo
# -> a diff of verified fixes (nothing is written without --write)
```

## Requirements files

`requirements.txt` (runtime) and `requirements-dev.txt` (dev + docs) mirror the
`pyproject.toml` dependency groups for tooling that expects them. `pyproject.toml`
is the canonical source of truth.

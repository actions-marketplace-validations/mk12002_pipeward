# Installation

Portcullis requires **Python 3.11+** and has a single runtime dependency
(`ruamel.yaml`).

## From a checkout

```bash
git clone https://github.com/mk12002/Portcullis
cd Portcullis
pip install -e .            # editable install, exposes the `portcullis` command
portcullis version
```

## From PyPI

Once published:

```bash
pip install portcullis-scanner
```

## Without installing Python

- **GitHub Action:** `uses: mk12002/Portcullis@<sha>`. See [Integrations](integrations.md).
- **Docker:** `docker build -t portcullis .`, then
  `docker run --rm -v "$PWD:/repo" portcullis scan .`
- **pre-commit:** add the `portcullis` hook from this repository.

## Development install

```bash
pip install -e ".[dev]"    # adds pytest, ruff, mypy, jsonschema
pip install -e ".[docs]"   # adds mkdocs + mkdocs-material for the docs site
```

Run the checks:

```bash
pytest --cov=portcullis    # 337 tests, coverage gate 90% in CI
ruff check . && ruff format --check .
mypy src/portcullis
portcullis scan .          # dogfood: the repository must scan 100/100
```

## Verify it works

```bash
portcullis scan examples/vulnerable-repo --format all --out ./demo-report
# -> 0/100 (grade F), P0 findings and an attack path; open demo-report/report.html
portcullis scan examples/clean-repo
# -> 100/100 (grade A)
portcullis fix examples/vulnerable-repo
# -> a diff of verified fixes (nothing is written without --write)
```

## Requirements files

`requirements.txt` (runtime) and `requirements-dev.txt` (dev + docs) mirror the
`pyproject.toml` dependency groups for tooling that expects them. `pyproject.toml`
is the canonical source of truth.

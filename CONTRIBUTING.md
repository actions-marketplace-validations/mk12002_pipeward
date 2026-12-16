# Contributing to Pipeward

## Setup

```bash
pip install -e ".[dev]"
python -m pytest --cov=pipeward --cov-fail-under=90   # full suite + coverage gate
python -m ruff check . && python -m ruff format --check .
python -m mypy src/pipeward
python -m pipeward scan .                             # dogfood: must stay 100/100
```

All of these must pass before a PR. CI runs the same commands, plus the
GitHub Action smoke test and a package build.

## Adding a platform

1. Create `src/pipeward/platforms/<name>.py` subclassing `platforms.base.Platform`:
   - `matches(rel_path)` — is this repo-relative POSIX path a pipeline file of yours?
   - `parse(text, rel_path) -> Pipeline` — emit the **normalized model** (`core/models.py`): triggers with `untrusted_privileged`/`untrusted_input` classification, jobs with `reachable_from_untrusted` computed at parse time, steps with `run`/`uses`/`env` and accurate line numbers.
2. Register it in `platforms/__init__.py::ALL_PLATFORMS`. The CLI, the config
   file and the default `ScanConfig.platforms` are derived from it; add the
   name to the default set in `core/models.py::ScanConfig` too.
3. Ship an **inert-but-vulnerable fixture** plus a clean fixture, and a test asserting exact rule firings.
4. If your parse is structural rather than faithful (like Jenkins/Groovy), set `fidelity="best-effort"` — rules then cap confidence at MEDIUM automatically. Document the reduced fidelity; never overclaim.

5. Map the platform's includes or remote templates to `IncludeRef` so the
   R3 supply-chain checks apply, and its untrusted variables to a sink helper
   in `core/taint.py` so R2 applies.

Because rules run against the normalized model, a new platform gets all seven
rule families for free wherever it can express the construct.

## Adding a check or a rule

A **check** is one finding `kind`. Most new detections are a check inside an
existing rule family (R1–R7). A new family is only needed for a new category.

1. Add the detection to the right module in `src/pipeward/rules/`, or create
   a new module with:
   - `RULES: list[RuleMeta]` — id, name, summary, and an honest **false-positive note** (mandatory; it ships in `rules list` and SARIF help).
   - `check(pipeline: Pipeline, config: ScanConfig) -> list[Finding]` — operate on the normalized model only; platform-specific syntax belongs in parsers.
2. Register a new module in `rules/__init__.py::ALL_RULE_MODULES`.
3. **Add a `CheckInfo` entry** to `rules/catalog.py`: kind, rule, title,
   platforms, OWASP CI/CD risk, CWE, a plain-language explanation, and
   whether it can be autofixed. It feeds `explain`, `rules list --checks` and
   the SARIF rule metadata. Add a one-line "how to fix" to `FIXES` in the
   same file; `explain` prints it. Tests fail if any emitted kind is missing
   from the catalog or has no fix line.
4. **Document it** in `docs/architecture/detection-rules.md` (a test checks
   that every kind appears there) and in `docs/methodology/owasp-mapping.md`.
5. Choose `base_severity` and `confidence` honestly. If the finding's danger already encodes trigger context (like R1), set `escalatable=False` so it isn't double-escalated.
6. Add truth-table rows to `tests/test_risk.py` if the rule introduces new priority interactions, and fixture assertions for each platform it fires on.
7. **Every `kind` your rule can emit must have an explicit test.** Run
   `pytest --cov=pipeward --cov-report=term-missing` and confirm your new
   branches are covered — a coverage pass is how we find "implemented but
   untested" behaviors (see `tests/test_rule_coverage_gaps.py`).
8. If you touch the SARIF emitter, `tests/test_sarif_schema.py` re-validates the
   output against the official SARIF 2.1.0 schema — keep it green. Install dev
   deps with `pip install -e ".[dev]"` (pulls in `jsonschema`, dev-only).

## The inert-fixture law (hard rule)

Fixtures must be **vulnerable-looking, harmless-acting**:

- Payloads are inert `echo` statements — never a working exploit, exfiltration step, or reverse shell, not even commented out.
- Secret-shaped strings must be obviously fake (contain `fake`/`fixture`/`0000`).
- URLs use reserved documentation domains (`example.com`) only.
- Every vulnerable fixture carries the `INERT-BUT-VULNERABLE FIXTURE` header.

`tests/test_inertness.py` enforces all of this automatically. A PR that weakens the guard or violates it will not be merged. Likewise: no fabricated CVEs, incident names, or accusations against real repositories anywhere in code, fixtures, or docs.

## Calibration over noise

Pipeline scanners that flood PRs with false HIGHs get disabled. When in doubt, lower the confidence, not the bar: LOW-confidence findings surface at P3 without blocking. Every rule's FP note should tell a reviewer exactly when the finding is safe to dismiss.

## Adding an autofix

Fixers live in `src/pipeward/fix.py` and edit lines of the original text so
comments and formatting are kept. Never re-serialize the YAML. Every fix is
verified by `fix_text`: the result must parse, the targeted (check, key path)
must be gone, the job count must not change, and no new check kind may
appear. If any of that fails, the fix is rolled back. Mark the check's
`autofix` in the catalog as `"safe"`, or as `"unsafe"` if it can change
behaviour (then it only runs with `--unsafe`). Add a test showing the fixed
output and that a second run changes nothing (idempotence).


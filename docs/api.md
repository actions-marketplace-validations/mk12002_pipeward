# Python API

Pipeward can be used as a library as well as a CLI. The package ships type
hints (`py.typed`), so your editor and `mypy` see the full API.

## Scan a path

```python
from pathlib import Path
from pipeward.core.engine import scan
from pipeward.core.models import ScanConfig

config = ScanConfig(  # every field is optional
    trusted_action_prefixes=("myorg/",),
    exclude=("tests/fixtures/**",),
    disabled=frozenset({"r6", "image-pinned-tag"}),  # lowercase rule ids or kinds
)
report = scan(Path("."), config)

print(report.score, report.grade, report.priority_counts)
for f in report.findings:
    print(f.rule_id, f.kind, f"{f.file_path}:{f.line}", f.severity.name, f.confidence.name)
for ap in report.attack_paths:
    print(ap.id, ap.severity.name, ap.title)
```

`ScanConfig` fields:

| Field | Default | Meaning |
|---|---|---|
| `platforms` | all six | `frozenset` of `github, gitlab, jenkins, azure, forgejo, gitea` |
| `trusted_action_prefixes` | `()` | `uses:` prefixes treated as first-party |
| `exclude` | `()` | Repo-relative globs that are not read |
| `disabled` | `frozenset()` | Lowercase rule ids (`r6`) or check kinds to skip |
| `baseline` | `frozenset()` | Fingerprints to treat as baselined (see `core.baseline.load_baseline`) |

## Render any format

Every emitter is a pure function of the `Report`:

```python
from pipeward.emitters import (
    emit_json,
    emit_html,
    emit_sarif,
    emit_markdown,
    emit_github,
    emit_codequality,
)

json_text = emit_json(report)  # canonical, deterministic
html_text = emit_html(report)  # self-contained, CSP-hardened
sarif_text = emit_sarif(report)  # SARIF 2.1.0 (schema-validated)
md_text = emit_markdown(report)  # PR-comment sized
gh_text = emit_github(report)  # ::error workflow annotations
cq_text = emit_codequality(report)  # GitLab Code Quality JSON
```

## Baselines and autofix

```python
from pipeward.core.baseline import load_baseline, render_baseline
from pipeward.fix import fix_text, fix_tree

Path(".pipeward-baseline.json").write_text(render_baseline(report), encoding="utf-8")
accepted = load_baseline(Path(".pipeward-baseline.json"))
report = scan(Path("."), ScanConfig(baseline=accepted))  # accepted -> report.baselined

result = fix_text(workflow_text, ".github/workflows/ci.yml")  # verified fixes
print(result.applied, result.skipped)
print(result.diff())
```

## Key types

- `Report`: `findings`, `baselined`, `suppressed`, `attack_paths`, `score`,
  `grade`, `file_scores`, `priority_counts`, `files_scanned`, `skipped`,
  `score_formula`, `coverage` (`complete`, `partial` or `none`) and `unread`.
  `score` is `None` when nothing was analyzed.
- `Finding`: `rule_id`, `kind`, `file_path`, `line`, `key_path`, `job_name`,
  `base_severity`, `severity`, `escalated`, `confidence`, `priority`,
  `message`, `remediation`, `evidence`, and the `fingerprint` property (stable
  and independent of line numbers).
- `AttackPath`: `id`, `title`, `severity`, `confidence`, `entry`, `hops`
  (`PathHop(label, description, file_path, line)`), `impact`,
  `finding_fingerprints`, `job`, `environment`, and `cloud_identities`: the AWS, Google or Azure
  identities that a login step of the job names in plain text.
- `pipeward.rules.catalog`: `CHECKS`, `BY_KIND[kind]` → `CheckInfo` (rule,
  title, platforms, OWASP, CWE, explanation, autofix).
- Enums: `Severity`, `Confidence`, `Priority`, all `IntEnum`. Note that
  **`Priority.P0 == 0` is falsy**, so always compare `priority is not None`.

A complete, runnable script is in [`examples/python_api.py`](examples.md).

## Determinism and safety

The API has the same guarantees as the CLI. It never executes pipeline
content, makes no network access, and returns deterministic results. Pass
`now=` to `scan()` to pin the timestamp for reproducible output in tests.

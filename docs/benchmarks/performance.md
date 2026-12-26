# Benchmarks

All numbers are reproducible with the commands shown. Environment: Python 3.11,
a laptop-class machine; your throughput will vary but the shape holds.

## Speed

The corpus was measured with Pipeward 0.3.0, the other rows with 0.2.0. Every scan includes
cross-file linking, taint propagation and attack paths.

| Workload | Files | Findings | Time | Throughput |
|---|---|---|---|---|
| Bundled GitHub fixtures | 2 | 13 | **~6 ms** | — |
| Cross-file `chain` fixture (linking + attack paths) | 5 | 7 | **~17 ms** | — |
| Real-world corpus (30 projects, 6 CI systems, 0.3.0) | 1,041 | 2,308 | **~13.6 s** | ~77 files/s* |
| Synthetic vulnerable workflows | 500 | 1,500 | **~1.1 s** | **~450 files/s** |
| Synthetic vulnerable workflows | 2,000 | 6,000 | **~4.5 s** | **~440 files/s** |

\* Real workflows are far larger than the synthetic ones. home-assistant's
generated agentic workflows run to 2,000+ lines each, and dotnet/runtime's 211
Azure templates take 2.9 s, the slowest project in the corpus. Throughput stays linear in the number of files
(the 500- and 2,000-file runs match), so linking does not add superlinear
cost.

Pipeward is single-pass and CPU-light; scanning a typical repository's handful
of pipeline files is effectively instant, and even a monorepo with hundreds of
workflows scans in seconds.

Reproduce the synthetic benchmark:

```python
import time, tempfile
from pathlib import Path
from pipeward.core.engine import scan
from pipeward.core.models import ScanConfig

wf = (
    "on: pull_request_target\npermissions: write-all\njobs:\n  j:\n"
    "    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
)
with tempfile.TemporaryDirectory() as d:
    wd = Path(d) / ".github" / "workflows"
    wd.mkdir(parents=True)
    for i in range(500):
        (wd / f"wf{i}.yml").write_text(wf)
    t = time.time()
    r = scan(Path(d), ScanConfig())
    print(len(r.files_scanned), "files in", round(time.time() - t, 2), "s")
```

## Robustness

Across the real-world sets (66 files from 10 projects for 0.1.0, and 1,041
files from 30 projects on six CI systems for 0.3.0, see
[Real-world evaluation](evaluation.md)):

- **Zero crashes.** Matrix jobs, reusable workflows, composite actions, YAML
  anchors, multi-document YAML, 2,000-line generated workflows, Azure
  templates and Jenkins global libraries were all handled.
- **Malformed or non-pipeline files** became LOW `parse-error` findings
  (warn and continue): 2 of 1,041 in the 0.3.0 run.
- **Hostile input stays linear.** One 800 KB line repeating an expression
  20,000 times scans in about 4 s (it was quadratic, minutes, before 0.2.0).
  Evidence is capped at 300 characters and identical findings collapse
  (`tests/test_security_hardening.py`).
- **Zero secret-value leaks** across every output format.

## Memory & footprint

- **One runtime dependency** (`ruamel.yaml`) — the whole install is small.
- Parsed pipelines are kept in memory for the scan so that files can be
  linked (reusable workflows, artifact chains). Raw file text is bounded:
  the parser refuses files over 2 MB and caps YAML expansion at 2M nodes
  (billion-laughs hardening), so a hostile file cannot exhaust memory.

## Accuracy / calibration

Pipeward is calibrated for **low false-positive noise**, not maximal findings.
On the real-world set it agreed directionally with a mature competitor (zizmor)
on which repos were healthy vs. problematic, while producing a prioritized,
lower-volume result (e.g. 81 findings / 0 P0 where a blanket linter reported 230 /
66 "high" on the same repo). Two calibration bugs found on real data were fixed
with regression tests. Full detail: [Real-world Evaluation](evaluation.md).

## Supported formats

| Platform | Files | Fidelity |
|---|---|---|
| GitHub Actions | `.github/workflows/*.y*ml`, `action.y*ml` | full |
| Forgejo / Gitea Actions | `.forgejo/workflows/`, `.gitea/workflows/` | full (GitHub dialect) |
| GitLab CI | `.gitlab-ci.yml` | full |
| Azure Pipelines | `azure-pipelines*.y*ml`, `.azure-pipelines/*.y*ml` | full (templates in other repositories are not fetched) |
| Jenkins | `Jenkinsfile*` | best-effort (Groovy; findings capped at MEDIUM confidence) |

Outputs: JSON, self-contained HTML (CSP-hardened), SARIF 2.1.0 (schema-validated),
Markdown, GitHub workflow annotations, GitLab Code Quality.

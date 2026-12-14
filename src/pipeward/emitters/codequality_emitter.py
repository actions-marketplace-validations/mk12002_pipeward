"""GitLab Code Quality report (``gl-code-quality-report.json``).

Upload it with ``artifacts: reports: codequality:`` and GitLab shows the
findings in the merge-request widget and diff — available on every GitLab
tier, unlike the security dashboards.
"""

from __future__ import annotations

import json

from portcullis.core.models import Priority, Report

_SEVERITY = {
    Priority.P0: "blocker",
    Priority.P1: "critical",
    Priority.P2: "major",
    Priority.P3: "minor",
}


def emit_codequality(report: Report) -> str:
    issues = []
    for f in report.findings:
        issues.append(
            {
                "type": "issue",
                "check_name": f"portcullis/{f.kind}",
                "description": f"[{f.rule_id}] {f.message}",
                "content": {"body": f"Remediation: {f.remediation}"},
                "categories": ["Security"],
                "severity": _SEVERITY.get(f.priority, "info") if f.priority is not None else "info",
                "fingerprint": f.fingerprint,
                "location": {"path": f.file_path, "lines": {"begin": max(1, f.line)}},
            }
        )
    return json.dumps(issues, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

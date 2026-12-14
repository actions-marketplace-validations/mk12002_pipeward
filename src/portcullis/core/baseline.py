"""Baselines: accept today's findings so a gate only fails on *new* ones.

A baseline is a JSON file of finding fingerprints (see
``Finding.fingerprint``: rule, kind, file, job, key path and evidence —
deliberately not the line number, so unrelated edits don't invalidate it).
Baselined findings are still reported, in their own section, but are excluded
from the score and from ``--fail-on``.
"""

from __future__ import annotations

import json
from pathlib import Path

from portcullis.core.models import Report

BASELINE_VERSION = 1


class BaselineError(Exception):
    """Unreadable or malformed baseline file."""


def load_baseline(path: Path) -> frozenset[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise BaselineError(f"{path}: not a portcullis baseline (missing 'findings' list)")
    fingerprints = set()
    for entry in data["findings"]:
        if isinstance(entry, dict) and isinstance(entry.get("fingerprint"), str):
            fingerprints.add(entry["fingerprint"])
        elif isinstance(entry, str):
            fingerprints.add(entry)
    return frozenset(fingerprints)


def render_baseline(report: Report) -> str:
    """Baseline JSON for every current finding (active and already-baselined)."""
    entries = [
        {
            "fingerprint": f.fingerprint,
            "rule_id": f.rule_id,
            "kind": f.kind,
            "file": f.file_path,
            "job": f.job_name,
        }
        for f in sorted(
            report.findings + report.baselined,
            key=lambda f: (f.file_path, f.rule_id, f.kind, f.fingerprint),
        )
    ]
    doc = {
        "version": BASELINE_VERSION,
        "tool": f"{report.tool} {report.version}",
        "note": "Accepted findings: reported but not scored or gated. Regenerate with "
        "`portcullis scan --write-baseline <file>`.",
        "findings": entries,
    }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"

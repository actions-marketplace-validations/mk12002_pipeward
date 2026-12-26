"""SARIF 2.1.0 emitter — code-scanning-ready results with physical locations.

One SARIF rule per check kind (``pwn-request``, ``indirect-injection`` …) so
code-scanning UIs group and filter precisely; the owning rule family (R1–R8)
is kept as a property and tag. Attack paths become extra results under the
``attack-path`` rule carrying ``codeFlows`` (entry → foothold → capability),
which GitHub code scanning renders as a step-by-step path.
"""

from __future__ import annotations

import json

from pipeward import TOOL_NAME, __version__
from pipeward.core.models import AttackPath, Report, Severity
from pipeward.rules import all_rule_metas
from pipeward.rules.catalog import CHECKS

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/mk12002/pipeward"

_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def _rules() -> list[dict]:
    family = {m.rule_id: m for m in all_rule_metas()}
    rules = []
    for check in CHECKS:
        meta = family[check.rule_id]
        rules.append(
            {
                "id": check.kind,
                "name": "".join(w.capitalize() for w in check.kind.split("-")),
                "shortDescription": {"text": check.title},
                "fullDescription": {"text": check.explanation},
                "help": {
                    "text": (
                        f"{check.explanation}\n\nRule family {check.rule_id} ({meta.name}): "
                        f"{meta.summary}\n\nFalse-positive note: {meta.fp_note}\n\n"
                        f"OWASP: {check.owasp} · {check.cwe}"
                    )
                },
                "helpUri": f"{INFORMATION_URI}/blob/main/docs/architecture/detection-rules.md",
                "properties": {
                    "rule_family": check.rule_id,
                    "tags": ["security", check.rule_id, check.owasp, check.cwe],
                },
            }
        )
    rules.append(
        {
            "id": "attack-path",
            "name": "AttackPath",
            "shortDescription": {"text": "End-to-end attack path"},
            "fullDescription": {
                "text": "An untrusted entry chained to a code-execution foothold and the "
                "secrets, tokens or publishing capability it can reach."
            },
            "help": {"text": "See the linked findings; fixing the foothold breaks the path."},
            "properties": {"rule_family": "AP", "tags": ["security", "attack-path"]},
        }
    )
    return rules


def _location(path: str, line: int, message: str | None = None) -> dict:
    loc: dict = {
        "physicalLocation": {
            "artifactLocation": {"uri": path},
            "region": {"startLine": max(1, line)},
        }
    }
    if message:
        loc["message"] = {"text": message}
    return loc


def _path_result(path: AttackPath, rule_index: int) -> dict:
    first = path.hops[1] if len(path.hops) > 1 else path.hops[0]
    return {
        "ruleId": "attack-path",
        "ruleIndex": rule_index,
        "level": _LEVELS[path.severity],
        "message": {
            "text": f"[{path.severity.name}/{path.confidence.name} confidence] Attack path: "
            f"{path.title}. Impact: {'; '.join(path.impact)}."
        },
        "locations": [_location(first.file_path, first.line)],
        "codeFlows": [
            {
                "message": {"text": path.entry},
                "threadFlows": [
                    {
                        "locations": [
                            {
                                "location": _location(h.file_path, h.line, h.description),
                                "kinds": [h.label],
                            }
                            for h in path.hops
                        ]
                    }
                ],
            }
        ],
        "partialFingerprints": {"pipewardFinding": path.id},
        "properties": {
            "attack_path_id": path.id,
            "security-severity": _SECURITY_SEVERITY[path.severity],
            "finding_fingerprints": path.finding_fingerprints,
        },
    }


def emit_sarif(report: Report) -> str:
    rules = _rules()
    rule_index = {r["id"]: i for i, r in enumerate(rules)}

    results = []
    for f in report.findings:
        severity = f.severity if f.severity is not None else f.base_severity
        results.append(
            {
                "ruleId": f.kind,
                "ruleIndex": rule_index[f.kind],
                "level": _LEVELS[severity],
                "message": {
                    "text": f"[{severity.name}/{f.confidence.name} confidence] {f.message} "
                    f"Remediation: {f.remediation}"
                },
                "locations": [
                    {
                        **_location(f.file_path, f.line),
                        "logicalLocations": (
                            [{"name": f.job_name, "kind": "member"}] if f.job_name else []
                        ),
                    }
                ],
                "partialFingerprints": {"pipewardFinding": f.fingerprint},
                "properties": {
                    "rule_family": f.rule_id,
                    "kind": f.kind,
                    "priority": f.priority.name if f.priority is not None else None,
                    "confidence": f.confidence.name,
                    "untrusted_reachable": f.untrusted_reachable,
                    "escalated": f.escalated,
                    "security-severity": _SECURITY_SEVERITY[severity],
                },
            }
        )
    for path in report.attack_paths:
        results.append(_path_result(path, rule_index["attack-path"]))

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "columnKind": "utf16CodeUnits",
                "properties": {"coverage": report.coverage, "filesUnread": report.unread},
            }
        ],
    }
    return json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

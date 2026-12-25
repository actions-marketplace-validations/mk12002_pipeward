"""GitHub Actions workflow-command annotations.

Printed to stdout inside a GitHub Actions job, each line becomes an inline
annotation on the pull-request diff (``::error file=…,line=…::message``) — no
SARIF upload or code-scanning licence required. Also written to
``report.github.txt`` so the output is inspectable outside Actions.
"""

from __future__ import annotations

from pipeward.core.models import Priority, Report

_COMMAND = {
    Priority.P0: "error",
    Priority.P1: "error",
    Priority.P2: "warning",
    Priority.P3: "notice",
}


def _escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_prop(value: str) -> str:
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def emit_github(report: Report) -> str:
    lines = []
    for f in report.findings:
        command = _COMMAND.get(f.priority, "notice") if f.priority is not None else "notice"
        title = f"Pipeward {f.priority.name if f.priority is not None else ''} {f.kind}".strip()
        message = f"{f.message} Fix: {f.remediation}"
        lines.append(
            f"::{command} file={_escape_prop(f.file_path)},line={max(1, f.line)},"
            f"title={_escape_prop(title)}::{_escape_data(message)}"
        )
    for path in report.attack_paths:
        hop = path.hops[1] if len(path.hops) > 1 else path.hops[0]
        route = " -> ".join(f"{h.label}: {h.description}" for h in path.hops)
        lines.append(
            f"::error file={_escape_prop(hop.file_path)},line={max(1, hop.line)},"
            f"title={_escape_prop('Pipeward attack path ' + path.id)}::"
            f"{_escape_data(path.title + '. ' + route)}"
        )
    lines.append(
        f"::{'notice' if report.coverage == 'complete' else 'warning'} title=Pipeward::"
        f"score {_escape_data(report.verdict)} — "
        f"{len(report.findings)} finding(s), {len(report.attack_paths)} attack path(s)"
    )
    return "\n".join(lines) + "\n"

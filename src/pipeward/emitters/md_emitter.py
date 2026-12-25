"""Markdown emitter — a compact summary sized for PR comments and chat.

Same data as JSON/HTML, formatted as GitHub-flavored markdown: score line,
priority counts, a findings table, and remediation details in collapsible
sections. Deterministic like every other emitter.
"""

from __future__ import annotations

from pipeward.core.models import Report

_MAX_TABLE_ROWS = 30


# Report text comes from scanned files (job names, step names, evidence), which
# an attacker controls in a pull request, and Markdown reports are rendered as
# HTML in PR comments and job summaries. Escape HTML and neutralize Markdown
# syntax so scanned content can never inject markup, links or images.
_MD_SPECIAL = "\\`*_[]!|~#"


def _cell(value: object) -> str:
    """Untrusted text for Markdown prose or a table cell."""
    text = " ".join(str(value).split())
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return "".join("\\" + ch if ch in _MD_SPECIAL else ch for ch in text)


def _code(value: object) -> str:
    """Untrusted text inside an inline code span (no backticks to break out)."""
    text = " ".join(str(value).split()).replace("`", "'")
    return text.replace("|", "\\|")


def emit_markdown(report: Report) -> str:
    counts = report.priority_counts
    lines: list[str] = []
    lines.append("## 🛡️ Pipeward — pipeline security report")
    lines.append("")
    lines.append(
        f"**Score: {report.verdict}** · "
        f"P0: **{counts['P0']}** · P1: **{counts['P1']}** · "
        f"P2: {counts['P2']} · P3: {counts['P3']} · "
        f"files scanned: {len(report.files_scanned)}"
    )
    lines.append("")
    lines.append(
        f"<sub>target `{_code(report.target)}` · generated {report.generated_at} · "
        f"pipeward v{report.version} · {report.score_formula}</sub>"
    )
    lines.append("")

    if report.coverage_note:
        lines.append(f"> **Incomplete scan.** {_cell(report.coverage_note)}")
        lines.append("")

    if report.attack_paths:
        lines.append(f"### ⛓️ Attack paths ({len(report.attack_paths)})")
        lines.append("")
        for path in report.attack_paths[:10]:
            lines.append(
                f"- **{path.severity.name}** · `{_code(path.id)}` · {_cell(path.title)} "
                f"({path.confidence.name} confidence)"
            )
            for hop in path.hops:
                lines.append(
                    f"  - *{hop.label}* — {_cell(hop.description)} "
                    f"(`{_code(hop.file_path)}:{hop.line}`)"
                )
            lines.append(f"  - **impact:** {_cell('; '.join(path.impact))}")
        if len(report.attack_paths) > 10:
            lines.append(f"- *…and {len(report.attack_paths) - 10} more in the JSON/HTML report.*")
        lines.append("")

    if not report.findings and report.coverage == "none":
        lines.append("Nothing was analyzed, so there is no result.")
    elif not report.findings:
        lines.append(
            "✅ **No findings.** All discovered pipeline files parse cleanly "
            "and match no detection rule."
        )
    else:
        lines.append(
            "| Priority | Rule | Location | Job | Severity | Confidence | Untrusted | Finding |"
        )
        lines.append("|---|---|---|---|---|---|---|---|")
        for f in report.findings[:_MAX_TABLE_ROWS]:
            sev = f.severity or f.base_severity
            pr = f.priority.name if f.priority is not None else "—"
            lines.append(
                f"| **{pr}** | {f.rule_id} `{_code(f.kind)}` "
                f"| `{_code(f.file_path)}:{f.line}` | {_cell(f.job_name or '—')} "
                f"| {sev.name}{' ↑' if f.escalated else ''} | {f.confidence.name} "
                f"| {'⚠️ yes' if f.untrusted_reachable else 'no'} | {_cell(f.message)} |"
            )
        if len(report.findings) > _MAX_TABLE_ROWS:
            lines.append("")
            lines.append(
                f"*…and {len(report.findings) - _MAX_TABLE_ROWS} more — see the full "
                "JSON/HTML report.*"
            )
        lines.append("")
        lines.append("<details><summary><b>Remediations</b></summary>")
        lines.append("")
        for f in report.findings:
            lines.append(
                f"- **{f.rule_id} `{_code(f.kind)}`** at `{_code(f.file_path)}:{f.line}` — "
                f"{_cell(f.remediation)}"
            )
        lines.append("")
        lines.append("</details>")

    if report.baselined:
        lines.append("")
        lines.append(
            f"<sub>{len(report.baselined)} known finding(s) accepted by the baseline "
            "(reported in JSON/HTML, not scored or gated).</sub>"
        )
    if report.suppressed:
        lines.append("")
        lines.append(
            f"<sub>{len(report.suppressed)} finding(s) suppressed by inline "
            "`pipeward: ignore` comments.</sub>"
        )
    if report.skipped:
        lines.append("")
        lines.append("<details><summary>Warnings & notes</summary>")
        lines.append("")
        for entry in report.skipped:
            lines.append(f"- `{_code(entry['file'])}` — {_cell(entry['reason'])}")
        lines.append("")
        lines.append("</details>")

    lines.append("")
    lines.append(
        "<sub>↑ = severity escalated one level because the job is reachable from an "
        "untrusted trigger. Static analysis approximates reachability — see the "
        "project README for limitations.</sub>"
    )
    return "\n".join(lines) + "\n"

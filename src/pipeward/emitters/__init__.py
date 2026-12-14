"""Output emitters: canonical JSON, self-contained HTML, SARIF 2.1.0, Markdown,
GitHub annotations and GitLab Code Quality."""

from pipeward.emitters.codequality_emitter import emit_codequality
from pipeward.emitters.github_emitter import emit_github
from pipeward.emitters.html_emitter import emit_html
from pipeward.emitters.json_emitter import emit_json
from pipeward.emitters.md_emitter import emit_markdown
from pipeward.emitters.sarif_emitter import emit_sarif

EMITTERS = {
    "json": emit_json,
    "html": emit_html,
    "sarif": emit_sarif,
    "md": emit_markdown,
    "github": emit_github,
    "gitlab": emit_codequality,
}
# Output file name per format, relative to --out.
FILENAMES = {
    "json": "report.json",
    "html": "report.html",
    "sarif": "report.sarif",
    "md": "report.md",
    "github": "report.github.txt",
    "gitlab": "gl-code-quality-report.json",
}
# "all" = the four document formats (annotations and Code Quality are CI-specific).
ALL_FORMATS = ("json", "html", "sarif", "md")

__all__ = [
    "ALL_FORMATS",
    "EMITTERS",
    "FILENAMES",
    "emit_codequality",
    "emit_github",
    "emit_html",
    "emit_json",
    "emit_markdown",
    "emit_sarif",
]

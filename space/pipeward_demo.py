"""The Python side of the browser demo: a pipeline definition in, Pipeward's own HTML report out.

``worker.js`` runs this inside Pyodide, using the released package from PyPI.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from pipeward.core.engine import scan
from pipeward.core.models import ScanConfig
from pipeward.emitters import emit_html
from pipeward.platforms.azure_pipelines import AzurePipelinesPlatform

# Where each platform keeps its pipeline, so the scanner recognizes the pasted text.
PATHS = {
    "github": ".github/workflows/pasted.yml",
    "gitlab": ".gitlab-ci.yml",
    "jenkins": "Jenkinsfile",
    "azure": "azure-pipelines.yml",
}

MAX_INPUT_BYTES = 2_000_000


def _message(text: str) -> str:
    return json.dumps({"message": text})


def detect(text: str) -> str:
    """Best guess at the platform."""
    if "pipeline {" in text or "\nnode" in text or "stage(" in text:
        return "jenkins"
    if AzurePipelinesPlatform().sniff(text):
        return "azure"
    keys = {line.split(":")[0] for line in text.splitlines() if line[:1].isalpha()}
    if "jobs" in keys or "on" in keys:
        return "github"
    jobs_with_script = any(line.lstrip().startswith("script:") for line in text.splitlines())
    return "gitlab" if "stages" in keys or jobs_with_script else "github"


def scan_text(text: str, kind: str = "auto") -> str:
    """Return JSON with the report as ``html``, or a ``message`` about a problem."""
    if not text.strip():
        return _message("Paste a pipeline first, or load an example.")
    data = text.encode("utf-8", "replace")
    if len(data) > MAX_INPUT_BYTES:
        return _message("That is over 2 MB. Run Pipeward locally for input this large.")

    previous = Path.cwd()
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary).resolve()
        target = folder / PATHS[kind if kind in PATHS else detect(text)]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        os.chdir(folder)
        try:
            report = scan(Path(), ScanConfig())
        finally:
            os.chdir(previous)
    report.target = "pasted pipeline"  # not the temporary folder
    return json.dumps({"html": emit_html(report)})

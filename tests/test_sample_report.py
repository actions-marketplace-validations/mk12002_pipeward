"""The committed sample report must match what the code produces today."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _generator():
    spec = importlib.util.spec_from_file_location(
        "generate_sample_report", ROOT / "scripts" / "generate_sample_report.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_sample_report_is_current():
    gen = _generator()
    stale = []
    for name, text in gen.render().items():
        committed = (gen.OUT / name).read_text(encoding="utf-8").replace("\r\n", "\n")
        if committed != text:
            stale.append(name)
    assert not stale, f"regenerate with `python scripts/generate_sample_report.py`: {stale}"


def test_sample_report_shows_every_platform_and_no_local_paths():
    report = _generator().build()
    platforms = {p.split("/")[0] for p in report.files_scanned}
    assert {"azure", "chain", "github", "gitlab", "jenkins", "clean"} <= platforms
    assert len(report.attack_paths) >= 5
    assert report.target == "tests/fixtures"

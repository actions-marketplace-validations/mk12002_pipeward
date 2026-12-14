"""Regenerate the committed sample report in docs/sample-report/.

The sample scans every bundled fixture (all five platforms, the cross-file
attack-path chain, and the clean twins) with a pinned timestamp and a
repository-relative target, so the output is byte-identical on every machine.
tests/test_sample_report.py fails if the committed files drift from the code.

    python scripts/generate_sample_report.py
"""

from __future__ import annotations

import sys
from pathlib import Path

from portcullis.core.engine import scan
from portcullis.core.models import Report, ScanConfig
from portcullis.emitters import ALL_FORMATS, EMITTERS, FILENAMES

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
OUT = ROOT / "docs" / "sample-report"
NOW = "2026-12-14T00:00:00+00:00"
TARGET = "tests/fixtures"


def build() -> Report:
    report = scan(FIXTURES, ScanConfig(exclude=("malformed/**",)), now=NOW)
    report.target = TARGET  # never embed a local absolute path
    return report


def render() -> dict[str, str]:
    report = build()
    return {FILENAMES[fmt]: EMITTERS[fmt](report) for fmt in ALL_FORMATS}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in render().items():
        (OUT / name).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {OUT.relative_to(ROOT).as_posix()}/{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

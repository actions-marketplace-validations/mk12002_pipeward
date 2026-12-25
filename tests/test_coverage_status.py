"""A scan that checked nothing, or could not read a file, must never look like a pass."""

from __future__ import annotations

import json

import pytest
from conftest import write_tree

from pipeward.cli import main
from pipeward.core.engine import scan
from pipeward.emitters import EMITTERS

CLEAN = "on: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: make\n"
BROKEN = "on: push\njobs:\n  a: [\n"
WORKFLOWS = ".github/workflows/"


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    def _run(files: dict[str, str], *args: str) -> tuple[int, str, str]:
        (tmp_path / "repo").mkdir(exist_ok=True)
        write_tree(tmp_path / "repo", files)
        monkeypatch.chdir(tmp_path)
        code = main(["scan", "repo", "--format", "none", *args])
        return code, *capsys.readouterr()

    return _run


def test_nothing_to_scan_is_not_a_pass(run):
    code, out, err = run({"README.md": "hello"})
    assert code == 0  # unchanged default: existing CI jobs keep working
    assert "not analyzed" in out and "100" not in out and "grade" not in out
    assert "No pipeline file was found" in err and "Jenkinsfile" in err


def test_unread_file_gives_no_grade(run):
    code, out, err = run({WORKFLOWS + "ok.yml": CLEAN, WORKFLOWS + "bad.yml": BROKEN})
    assert code == 0
    assert "99/100 (partial: 1 file(s) could not be read)" in out
    assert WORKFLOWS + "bad.yml" in err


def test_only_unreadable_files_means_not_analyzed(tmp_path):
    report = scan(write_tree(tmp_path, {WORKFLOWS + "bad.yml": BROKEN}))
    assert (report.score, report.grade, report.coverage) == (None, "", "none")
    assert report.unread == [WORKFLOWS + "bad.yml"] and report.files_scanned
    assert [f.kind for f in report.findings] == ["parse-error"]


def test_parse_reason_names_the_file_once(tmp_path):
    report = scan(write_tree(tmp_path, {WORKFLOWS + "bad.yml": BROKEN}))
    reason = report.skipped[0]["reason"]
    assert "bad.yml" not in reason and "\n" not in reason


def test_complete_scan_is_unchanged(tmp_path):
    report = scan(write_tree(tmp_path, {WORKFLOWS + "ok.yml": CLEAN}))
    assert (report.score, report.grade, report.coverage, report.unread) == (
        100,
        "A",
        "complete",
        [],
    )
    assert report.verdict == "100/100 (grade A)" and not report.coverage_note


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({}, 1),
        ({WORKFLOWS + "ok.yml": CLEAN, WORKFLOWS + "bad.yml": BROKEN}, 1),
        ({WORKFLOWS + "ok.yml": CLEAN}, 0),
    ],
)
def test_require_complete(run, files, expected):
    assert run(files, "--require-complete")[0] == expected
    assert run({**files, ".pipeward.yml": "require-complete: true\n"})[0] == expected


def test_require_complete_must_be_a_boolean(run):
    code, _out, err = run({".pipeward.yml": "require-complete: maybe\n"})
    assert code == 2 and "true or false" in err


@pytest.mark.parametrize("fmt", sorted(EMITTERS))
def test_no_format_shows_a_pass_for_an_empty_scan(tmp_path, fmt):
    text = EMITTERS[fmt](scan(tmp_path))
    assert "100/100" not in text and "None" not in text and ">clean<" not in text
    if fmt == "json":
        summary = json.loads(text)["summary"]
        assert summary["score"] is None and summary["coverage"] == "none"


def test_typo_gets_a_suggestion(capsys):
    assert main(["sacn", "."]) == 2
    assert "did you mean 'scan'?" in capsys.readouterr().err
    assert main(["zzz"]) == 2
    assert "choose from scan, fix" in capsys.readouterr().err

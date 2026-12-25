"""The browser demo in ``space/`` must match this version and its own examples."""

from __future__ import annotations

import importlib.util
import json
import re
import tomllib
from pathlib import Path

import pytest

from pipeward import __version__

SPACE = Path(__file__).resolve().parent.parent / "space"


@pytest.fixture(scope="module")
def demo():
    spec = importlib.util.spec_from_file_location("pipeward_demo", SPACE / "pipeward_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _example(name: str) -> str:
    return (SPACE / name).read_text(encoding="utf-8")


def _scan(demo, text: str, kind: str) -> dict[str, str]:
    return json.loads(demo.scan_text(text, kind))


def test_worker_installs_this_version():
    pinned = re.search(r'PIPEWARD = "([^"]+)"', _example("worker.js"))
    assert pinned and pinned[1] == __version__


def test_worker_names_every_dependency():
    """The worker skips dependency lookup, so a new dependency must be added there by hand."""
    project = tomllib.loads((SPACE.parent / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["dependencies"] == ["ruamel.yaml>=0.18,<0.19"]
    assert re.search(r'RUAMEL = "0\.18\.\d+"', _example("worker.js"))


def test_page_names_existing_examples():
    names = re.findall(r'data-example="([^"]+)"', _example("index.html"))
    assert len(names) == 2 and all((SPACE / name).is_file() for name in names)


@pytest.mark.parametrize("text", ["", "  \n"])
def test_empty_input_gets_a_message(demo, text):
    assert set(_scan(demo, text, "")) == {"message"}


def test_oversized_input_is_refused(demo):
    assert "2 MB" in _scan(demo, "#" * (demo.MAX_INPUT_BYTES + 1), "")["message"]


def test_vulnerable_example_is_flagged(demo):
    html = _scan(demo, _example("example-vulnerable.yml"), "auto")["html"]
    assert "P0" in html and "pull_request_target" in html
    assert "pasted pipeline" in html  # no temporary folder leaks into the report


def test_hardened_example_scores_100(demo):
    html = _scan(demo, _example("example-hardened.yml"), "auto")["html"]
    assert "100 /100" in re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("on: push\njobs:\n  a:\n    steps: []\n", "github"),
        ("stages: [test]\nunit:\n  script: make test\n", "gitlab"),
        ("unit:\n  script:\n    - make test\n", "gitlab"),
        ("pipeline {\n  agent any\n}\n", "jenkins"),
        ("trigger: [main]\npool:\n  vmImage: ubuntu-latest\nsteps:\n  - script: make\n", "azure"),
    ],
)
def test_platform_is_detected(demo, text, expected):
    assert demo.detect(text) == expected


def test_the_page_offers_every_platform(demo):
    kinds = re.findall(r'<option value="([^"]+)"', _example("index.html"))
    assert set(kinds) == {"auto", *demo.PATHS}


def test_the_report_needs_no_scripts_and_escapes_input(demo):
    """The page shows it in a sandboxed frame, so it must work without JavaScript."""
    text = "on: push\njobs:\n  a:\n    steps:\n      - uses: '<script>alert(1)</script>@v1'\n"
    assert "<script" not in _scan(demo, text, "github")["html"].lower()

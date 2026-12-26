"""End-to-end tests: the real CLI in a subprocess, and the shipped integration
files (GitHub Action script, pre-commit hook, GitLab template, Dockerfile)
driven exactly as their platforms would run them."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import write_tree

from pipeward.platforms.base import load_yaml

ROOT = Path(__file__).resolve().parent.parent
VULN_REPO = ROOT / "examples" / "vulnerable-repo"
CLEAN_REPO = ROOT / "examples" / "clean-repo"
PY = sys.executable


def cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [PY, "-m", "pipeward", *args],
        cwd=cwd or ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=120,
    )


# -- the CLI as a user runs it ---------------------------------------------------------


def test_module_entry_point_and_version():
    r = cli("--version")
    assert r.returncode == 0 and r.stdout.startswith("pipeward ")


def test_full_scan_writes_every_format_and_gates(tmp_path):
    out = tmp_path / "out"
    r = cli(
        "scan",
        str(VULN_REPO),
        "--format",
        "all,github,gitlab",
        "--out",
        str(out),
        "--fail-on",
        "P0",
        "--no-config",
    )
    assert r.returncode == 1, r.stderr
    assert "gate:" in r.stderr and "score: 0/100 (grade F)" in r.stdout
    names = {p.name for p in out.iterdir()}
    assert names == {
        "report.json",
        "report.html",
        "report.sarif",
        "report.md",
        "report.github.txt",
        "gl-code-quality-report.json",
    }
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["summary"]["attack_paths_total"] >= 1
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "pipeward"
    assert json.loads((out / "gl-code-quality-report.json").read_text(encoding="utf-8"))
    assert "::error file=" in r.stdout  # github format is echoed for the runner


def test_clean_repo_passes_strictest_gate():
    r = cli("scan", str(CLEAN_REPO), "--format", "none", "--fail-on", "P3", "--no-config")
    assert r.returncode == 0 and "100/100 (grade A)" in r.stdout


def test_baseline_lifecycle(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(VULN_REPO, repo)
    base = tmp_path / "baseline.json"
    assert (
        cli(
            "scan", str(repo), "--format", "none", "--write-baseline", str(base), "--no-config"
        ).returncode
        == 0
    )
    r = cli(
        "scan",
        str(repo),
        "--format",
        "none",
        "--baseline",
        str(base),
        "--fail-on",
        "P3",
        "--no-config",
    )
    assert r.returncode == 0 and "baselined:" in r.stdout
    wf = repo / ".github" / "workflows" / "new.yml"
    wf.write_text(
        "on: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: example-org/tool@v1\n",
        encoding="utf-8",
    )
    r = cli(
        "scan",
        str(repo),
        "--format",
        "none",
        "--baseline",
        str(base),
        "--fail-on",
        "P3",
        "--no-config",
    )
    assert r.returncode == 1, "a new finding still trips the gate"


def test_config_file_drives_scan(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(VULN_REPO, repo)
    (repo / ".pipeward.yml").write_text(
        "fail-on: P0\nformat: [md]\nout: reports\n", encoding="utf-8"
    )
    r = cli("scan", str(repo))
    assert r.returncode == 1 and (repo / "reports" / "report.md").is_file()
    (repo / ".pipeward.yml").write_text("fail-on: P9\n", encoding="utf-8")
    r = cli("scan", str(repo))
    assert r.returncode == 2 and "fail-on" in r.stderr


def test_fix_roundtrip_keeps_line_endings(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(VULN_REPO, repo)
    wf = next((repo / ".github" / "workflows").glob("*.yml"))
    crlf = wf.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    wf.write_bytes(crlf)
    assert cli("fix", str(repo), "--check").returncode == 1
    assert cli("fix", str(repo), "--write").returncode == 0
    after = wf.read_bytes()
    assert after != crlf and after.count(b"\n") == after.count(b"\r\n")
    assert cli("fix", str(repo), "--check").returncode == 0
    before = cli("scan", str(VULN_REPO), "--format", "none", "--no-config").stdout
    now = cli("scan", str(repo), "--format", "none", "--no-config").stdout
    count = lambda s: int(re.search(r"P0:(\d+)", s).group(1))  # noqa: E731
    assert count(now) < count(before)


def test_explain_and_rules():
    r = cli("explain", "pwn-request")
    assert r.returncode == 0 and "CICD-SEC-4" in r.stdout
    assert cli("explain", "nope").returncode == 2
    r = cli("rules", "list", "--checks")
    assert r.returncode == 0 and "unsound-condition" in r.stdout


def test_usage_errors_exit_2(tmp_path):
    assert cli("scan", str(tmp_path / "missing")).returncode == 2
    assert cli("scan", str(tmp_path), "--format", "pdf").returncode == 2
    assert cli("scan", str(tmp_path), "--platforms", "circleci").returncode == 2
    assert cli("scan", str(tmp_path), "--baseline", str(tmp_path / "x.json")).returncode == 2


# -- shipped integration files ---------------------------------------------------------


def _bash() -> str | None:
    found = shutil.which("bash")
    if found and sys.platform == "win32" and "system32" in found.lower():
        return None  # WSL launcher, not a usable bash for this test
    return found


def _run_action_scan_step(tmp_path: Path, **env_overrides: str):
    """Run the action's `scan` step script with the env the runner would give it."""
    action = load_yaml((ROOT / "action.yml").read_text(encoding="utf-8"), "action.yml")
    steps = action["runs"]["steps"]
    scan_step = next(s for s in steps if s.get("id") == "scan")
    py = Path(PY).as_posix()
    shim = f'pipeward() {{ "{py}" -m pipeward "$@"; }}\npython() {{ "{py}" "$@"; }}\n'
    (tmp_path / "scan.sh").write_text(shim + scan_step["run"], encoding="utf-8", newline="\n")
    env = {
        **os.environ,
        "GITHUB_OUTPUT": (tmp_path / "out.txt").as_posix(),
        "GITHUB_STEP_SUMMARY": (tmp_path / "summary.md").as_posix(),
        "PC_PATH": VULN_REPO.as_posix(),
        "PC_FAIL_ON": "P0",
        "PC_FAIL_ON_PATH": "true",
        "PC_FORMAT": "html",
        "PC_OUT": "report",
        "PC_CONFIG": "",
        "PYTHONIOENCODING": "utf-8",
        **env_overrides,
    }
    r = subprocess.run(
        [_bash(), "scan.sh"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert r.returncode == 0, r.stderr  # the script records the code; a later step gates
    outputs = dict(line.split("=", 1) for line in (tmp_path / "out.txt").read_text().splitlines())
    return action, outputs


@pytest.mark.skipif(_bash() is None, reason="bash not available")
def test_github_action_scan_script(tmp_path):
    action, outputs = _run_action_scan_step(tmp_path)
    assert outputs["grade"] == "F" and outputs["exit-code"] == "1"
    assert int(outputs["attack-paths"]) >= 1 and outputs["sarif"] == "report/report.sarif"
    assert "pipeline security report" in (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert {"report.html", "report.sarif"} <= {p.name for p in (tmp_path / "report").iterdir()}
    # the declared outputs are exactly the ones the script writes
    for name in action["outputs"]:
        assert name in outputs


@pytest.mark.skipif(_bash() is None, reason="bash not available")
def test_github_action_config_none_ignores_a_pr_controlled_config(tmp_path):
    """A PR can add a .pipeward.yml that silences everything; `config: none` restores the gate."""
    repo = tmp_path / "pr-repo"
    shutil.copytree(VULN_REPO, repo)
    (repo / ".pipeward.yml").write_text(
        "disable: [R0, R1, R2, R3, R4, R5, R6, R7, R8]\n", encoding="utf-8"
    )
    (tmp_path / "a").mkdir()
    _, silenced = _run_action_scan_step(
        tmp_path / "a", PC_PATH=repo.as_posix(), PC_FAIL_ON_PATH="false"
    )
    assert silenced["exit-code"] == "0" and silenced["findings"] == "0"
    (tmp_path / "b").mkdir()
    _, gated = _run_action_scan_step(tmp_path / "b", PC_PATH=repo.as_posix(), PC_CONFIG="none")
    assert gated["exit-code"] == "1" and gated["grade"] == "F"


def test_github_action_is_secure_and_consistent():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    action = load_yaml(text, "action.yml")
    for step in action["runs"]["steps"]:
        assert "${{" not in str(step.get("run", "")), "inputs must reach shells via env:"
        uses = step.get("uses")
        if uses:
            assert re.search(r"@[0-9a-f]{40}$", uses), f"unpinned: {uses}"
    r = cli("scan", str(ROOT), "--format", "none", "--fail-on", "P3")
    assert r.returncode == 0, r.stdout + r.stderr


def test_pre_commit_hook_entry(tmp_path):
    hooks = load_yaml((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"), "h")
    (hook,) = hooks
    assert hook["id"] == "pipeward"
    argv = shlex.split(hook["entry"])
    assert argv[0] == "pipeward"
    pattern = re.compile(hook["files"])
    for path in (
        ".github/workflows/ci.yml",
        ".gitlab-ci.yml",
        "Jenkinsfile",
        "azure-pipelines.yml",
        ".pipeward.yml",
        "sub/action.yml",
    ):
        assert pattern.search(path), path
    assert not pattern.search("src/app.py")
    assert cli(*argv[1:], cwd=CLEAN_REPO).returncode == 0
    assert cli(*argv[1:], cwd=VULN_REPO).returncode == 1


def test_gitlab_template_command(tmp_path):
    tmpl = load_yaml(
        (ROOT / "templates" / "gitlab" / "pipeward.gitlab-ci.yml").read_text(encoding="utf-8"),
        "t",
    )
    job = tmpl["pipeward"]
    scan_line = next(s for s in job["script"] if s.startswith("pipeward "))
    scan_line = scan_line.replace('"$PIPEWARD_FAIL_ON"', job["variables"]["PIPEWARD_FAIL_ON"])
    argv = shlex.split(scan_line)[1:]
    repo = tmp_path / "repo"
    shutil.copytree(VULN_REPO, repo)
    r = cli(*argv, cwd=repo)
    assert r.returncode == 1
    report = job["artifacts"]["reports"]["codequality"]
    assert (repo / report).is_file(), "the artifact path matches what the scan writes"
    install = next(s for s in job["script"] if "pip install" in s)
    assert install.split()[-1] == "pipeward"


def test_dockerfile_matches_package():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert 'ENTRYPOINT ["pipeward"]' in text
    assert "USER scanner" in text
    assert re.search(r"^FROM \S+@sha256:[0-9a-f]{64}$", text, re.M), (
        "base image must be digest-pinned"
    )
    for src in re.findall(r"^COPY (.+) \./?\S*$", text, re.M):
        for part in src.split():
            assert (ROOT / part).exists(), part


def test_docs_and_packaging_use_one_name():
    """No leftovers of the old project name outside the changelog's rename note."""
    import tomllib

    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert meta["name"] == "pipeward" and "pipeward" in meta["scripts"]
    offenders = []
    for path in ROOT.rglob("*"):
        rel = path.relative_to(ROOT).as_posix()
        if (
            not path.is_file()
            or rel.split("/")[0]
            in {
                ".git",
                "portcullis_breakdown",
                "paper",
                "site",
                "build",
                "dist",
                ".venv",
                ".mypy_cache",
                ".ruff_cache",
                ".pytest_cache",
            }
            or "__pycache__" in rel
            or ".egg-info" in rel
            or rel in {"CHANGELOG.md", ".gitignore", "tests/test_integration.py"}
        ):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if "portcullis" in text.lower():
            offenders.append(rel)
    assert not offenders, offenders


@pytest.fixture(autouse=True)
def _no_repo_writes():
    """Integration tests must not leave files in the repository."""
    before = set(p.name for p in ROOT.iterdir())
    yield
    leaked = set(p.name for p in ROOT.iterdir()) - before - {".pytest_cache", ".coverage"}
    assert not leaked, f"test wrote into the repo: {leaked}"


def test_write_tree_helper_is_isolated(tmp_path):
    write_tree(tmp_path, {"a/b.yml": "x: 1\n"})
    assert (tmp_path / "a" / "b.yml").read_text(encoding="utf-8") == "x: 1\n"


def test_project_urls_point_at_files_that_exist():
    """PyPI shows these links; a blob/tree URL must name a real repository path."""
    import tomllib

    urls = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["urls"]
    prefix = "https://github.com/mk12002/pipeward/"
    for url in urls.values():
        assert url.startswith((prefix.rstrip("/"), "https://mk12002.github.io/pipeward/")), url
        for kind in ("blob/main/", "tree/main/"):
            if url.startswith(prefix + kind):
                assert (ROOT / url[len(prefix + kind) :]).exists(), url

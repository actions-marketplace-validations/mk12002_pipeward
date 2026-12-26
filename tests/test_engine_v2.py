"""0.2.0 engine features: config file, excludes, disable, per-check
suppression, baselines, weakest-link scoring + grades, attack paths, the
check catalog, and the new emitters."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FIXED_NOW, FIXTURES, kinds, scan_fixture, scan_tree, write_tree

from pipeward.core import risk
from pipeward.core.baseline import BaselineError, load_baseline, render_baseline
from pipeward.core.config import ConfigError, find_config, load_config
from pipeward.core.engine import _excluded, scan
from pipeward.core.models import ScanConfig
from pipeward.emitters import emit_codequality, emit_github, emit_html, emit_markdown, emit_sarif
from pipeward.rules.catalog import BY_KIND, CHECKS

VULN = (
    "on: pull_request_target\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
    '      - run: echo "${{ github.event.pull_request.title }}"\n'
)


# -- config -----------------------------------------------------------------------------


def test_config_roundtrip(tmp_path):
    cfg_path = tmp_path / ".pipeward.yml"
    cfg_path.write_text(
        "exclude: [a/**]\ndisable: R6\nplatforms: [github]\ntrusted-actions: [org/]\n"
        "fail-on: p1\nbaseline: b.json\nformat: [md, sarif]\nout: rep\n",
        encoding="utf-8",
    )
    assert find_config(tmp_path) == cfg_path
    cfg = load_config(cfg_path)
    assert cfg.exclude == ["a/**"] and cfg.disable == ["R6"] and cfg.platforms == ["github"]
    assert cfg.fail_on == "P1" and cfg.formats == ["md", "sarif"] and cfg.out == "rep"


@pytest.mark.parametrize(
    "text,needle",
    [
        ("excludes: [x]\n", "unknown key"),
        ("fail-on: P9\n", "fail-on"),
        ("- a\n- b\n", "mapping"),
        ("exclude: {a: 1}\n", "list of strings"),
        ("exclude: [\n", "YAML parse error"),
    ],
)
def test_config_errors(tmp_path, text, needle):
    path = tmp_path / ".pipeward.yml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match=needle):
        load_config(path)


def test_empty_config_is_fine(tmp_path):
    path = tmp_path / ".pipeward.yml"
    path.write_text("", encoding="utf-8")
    assert load_config(path).exclude == []


@pytest.mark.parametrize(
    "path,pattern,hit",
    [
        ("tests/fixtures/a/.github/workflows/x.yml", "tests/fixtures/**", True),
        ("tests/fixtures/x.yml", "tests/fixtures/", True),
        ("src/.github/workflows/x.yml", "tests/**", False),
        ("examples/x/.gitlab-ci.yml", "examples/*/.gitlab-ci.yml", True),
        ("a/b.yml", "./a/b.yml", True),
    ],
)
def test_exclude_patterns(path, pattern, hit):
    assert _excluded(path, (pattern,)) is hit


def test_exclude_and_disable_in_scan(tmp_path):
    write_tree(tmp_path, {".github/workflows/a.yml": VULN, "vendor/.github/workflows/b.yml": VULN})
    full = scan(tmp_path, ScanConfig(), now=FIXED_NOW)
    assert len(full.files_scanned) == 2
    part = scan(tmp_path, ScanConfig(exclude=("vendor/**",)), now=FIXED_NOW)
    assert part.files_scanned == [".github/workflows/a.yml"]
    off = scan(tmp_path, ScanConfig(disabled=frozenset({"R2", "dangerous-trigger"})), now=FIXED_NOW)
    assert not {"expression-injection", "dangerous-trigger"} & kinds(off)


def test_suppression_by_check_kind(tmp_path):
    text = VULN.replace(
        '      - run: echo "${{ github.event.pull_request.title }}"\n',
        "      # pipeward: ignore[expression-injection]\n"
        '      - run: echo "${{ github.event.pull_request.title }}"\n',
    )
    r = scan_tree(tmp_path, {".github/workflows/a.yml": text})
    assert "expression-injection" not in kinds(r)
    assert r.suppressed and r.suppressed[0]["kind"] == "expression-injection"


# -- baseline ----------------------------------------------------------------------------


def test_baseline_roundtrip_and_new_finding_still_gated(tmp_path):
    write_tree(tmp_path, {".github/workflows/a.yml": VULN})
    first = scan(tmp_path, ScanConfig(), now=FIXED_NOW)
    bpath = tmp_path / "baseline.json"
    bpath.write_text(render_baseline(first), encoding="utf-8")
    accepted = load_baseline(bpath)
    assert accepted == {f.fingerprint for f in first.findings}

    again = scan(tmp_path, ScanConfig(baseline=accepted), now=FIXED_NOW)
    assert again.findings == [] and len(again.baselined) == len(first.findings)
    assert again.score == 100

    # shifting lines keeps the baseline valid (fingerprints exclude line numbers)
    write_tree(tmp_path, {".github/workflows/a.yml": "# moved\n\n" + VULN})
    shifted = scan(tmp_path, ScanConfig(baseline=accepted), now=FIXED_NOW)
    assert shifted.findings == []

    # a genuinely new issue is still reported
    write_tree(
        tmp_path,
        {".github/workflows/a.yml": VULN + '      - run: echo "${{ github.event.issue.body }}"\n'},
    )
    newer = scan(tmp_path, ScanConfig(baseline=accepted), now=FIXED_NOW)
    assert [f.kind for f in newer.findings] == ["expression-injection"]


def test_baseline_errors(tmp_path):
    bad = tmp_path / "b.json"
    bad.write_text("{}", encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(bad)
    with pytest.raises(BaselineError):
        load_baseline(tmp_path / "missing.json")
    bad.write_text(json.dumps({"findings": ["abc", {"fingerprint": "def"}, 3]}), encoding="utf-8")
    assert load_baseline(bad) == {"abc", "def"}


# -- scoring -----------------------------------------------------------------------------


def test_weakest_link_score_does_not_saturate_on_many_files(tmp_path):
    files = {
        f".github/workflows/w{i}.yml": (
            "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n"
        )
        for i in range(12)
    }
    r = scan_tree(tmp_path, files)
    # each file: missing-permissions (P2) + unpinned-first-party (P2) = 90
    assert set(r.file_scores.values()) == {90}
    assert r.score == 90 and r.grade == "A"


def test_grades():
    assert [risk.grade(v) for v in (100, 90, 89, 75, 60, 40, 39, 0)] == list("AABBCDFF")
    assert risk.repo_score({}) is None


# -- attack paths ------------------------------------------------------------------------


def test_chain_fixture_attack_paths():
    report = scan_fixture("chain")
    titles = [p.title for p in report.attack_paths]
    assert any(t.startswith("artifact poisoning: 'build.yml' -> 'deploy.yml'") for t in titles)
    reusable = next(p for p in report.attack_paths if "'apply'" in p.title)
    assert reusable.severity.name == "CRITICAL"
    assert reusable.hops[0].file_path == ".github/workflows/triage.yml", "entry is the caller"
    assert {"oidc", "write-token"} <= {k for k in reusable.title.split("-> ")[-1].split(", ")}
    # composite runs with the caller's token: no invented capability, so no path
    assert not any("'composite'" in t for t in titles)


def test_no_path_without_capabilities(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            ".github/workflows/a.yml": (
                "on: pull_request_target\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                '    steps:\n      - run: echo "${{ github.event.pull_request.title }}"\n'
            )
        },
    )
    assert "expression-injection" in kinds(r) and r.attack_paths == []


def test_path_with_secrets_is_critical(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            ".github/workflows/a.yml": (
                "on: pull_request_target\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - env:\n          T: ${{ secrets.NPM_TOKEN }}\n"
                '        run: echo "${{ github.event.pull_request.title }}"\n'
            )
        },
    )
    (path,) = r.attack_paths
    assert path.severity.name == "CRITICAL" and "NPM_TOKEN" in path.hops[-1].description
    assert path.id.startswith("AP-") and path.finding_fingerprints


def test_path_names_the_job_and_the_roles_it_logs_in_to(tmp_path):
    login = (
        "      - uses: aws-actions/configure-aws-credentials@v4\n"
        "        with: {role-to-assume: '%s', aws-region: x}\n"
    )
    r = scan_tree(
        tmp_path,
        {
            ".github/workflows/a.yml": (
                "on: issue_comment\npermissions: {id-token: write}\njobs:\n  t:\n"
                "    runs-on: ubuntu-latest\n    environment: prod\n    steps:\n"
                + login % "arn:aws:iam::111122223333:role/x"
                + login % "${{ secrets.ROLE }}"
                + '      - run: echo "${{ github.event.comment.body }}"\n'
            )
        },
    )
    (path,) = r.attack_paths
    data = path.to_dict()
    assert (data["job"], data["environment"]) == ("t", "prod")
    assert data["cloud_identities"] == [
        {"provider": "AWS IAM role", "identity": "arn:aws:iam::111122223333:role/x"}
    ]


def test_fork_pull_request_reaches_no_secrets_or_token(tmp_path):
    # Plain pull_request: fork code gets no secrets and a read-only token.
    body = (
        "permissions: {contents: write}\njobs:\n  t:\n    runs-on: RUNNER\n"
        "    steps:\n      - env:\n          T: ${{ secrets.NPM_TOKEN }}\n"
        '        run: echo "${{ github.event.pull_request.title }}"\n'
    )
    hosted = scan_tree(
        tmp_path / "a",
        {".github/workflows/a.yml": "on: pull_request\n" + body.replace("RUNNER", "ubuntu-latest")},
    )
    assert "expression-injection" in kinds(hosted) and hosted.attack_paths == []
    self_hosted = scan_tree(
        tmp_path / "b",
        {".github/workflows/a.yml": "on: pull_request\n" + body.replace("RUNNER", "self-hosted")},
    )
    (path,) = self_hosted.attack_paths
    assert path.severity.name != "CRITICAL" and "self-hosted" in path.hops[-1].description


def test_secret_names_ignore_file_names(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            ".github/workflows/a.yml": (
                "on: pull_request_target\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - env:\n          T: ${{ secrets.NPM_TOKEN }}\n"
                '        run: node redact_secrets.cjs "${{ github.event.pull_request.title }}"\n'
            )
        },
    )
    (path,) = r.attack_paths
    assert "cjs" not in path.hops[-1].description


def test_gitlab_and_jenkins_paths():
    assert scan_fixture("gitlab").attack_paths, "MR injection + credential variables"
    assert scan_fixture("jenkins").attack_paths, "CHANGE_* interpolation + credentials()"
    assert scan_fixture("azure").attack_paths[0].hops[-1].label == "capability"


# -- catalog ------------------------------------------------------------------------------


def test_every_emitted_kind_is_catalogued():
    seen = set()
    for name in ("github", "gitlab", "jenkins", "azure", "chain", "clean", "malformed"):
        seen |= kinds(scan_fixture(name))
    assert seen <= set(BY_KIND), seen - set(BY_KIND)


def test_catalog_entries_are_well_formed():
    assert len(CHECKS) == len(BY_KIND)
    for c in CHECKS:
        assert c.rule_id in {"R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"}
        assert c.owasp.startswith("CICD-SEC-") and c.cwe.startswith("CWE-")
        assert c.explanation and c.title


def test_rules_reference_doc_lists_every_check():
    doc = (Path(__file__).parent.parent / "docs/architecture/detection-rules.md").read_text(
        encoding="utf-8"
    )
    missing = [c.kind for c in CHECKS if f"`{c.kind}`" not in doc]
    assert not missing, f"undocumented checks: {missing}"


# -- emitters -----------------------------------------------------------------------------


def test_sarif_attack_paths_have_code_flows():
    sarif = json.loads(emit_sarif(scan_fixture("chain")))
    paths = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "attack-path"]
    assert paths
    flow = paths[0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert flow[0]["kinds"] == ["entry"] and all("message" in loc["location"] for loc in flow)


def test_github_annotations():
    out = emit_github(scan_fixture("github"))
    lines = out.strip().splitlines()
    assert lines[0].startswith("::error file=.github/workflows/")
    assert lines[-1].startswith("::notice title=Pipeward::score")
    assert all("\n" not in ln for ln in lines)


def test_gitlab_code_quality():
    issues = json.loads(emit_codequality(scan_fixture("gitlab")))
    assert issues and {i["type"] for i in issues} == {"issue"}
    assert {i["severity"] for i in issues} <= {"blocker", "critical", "major", "minor", "info"}
    assert len({i["fingerprint"] for i in issues}) == len(issues)
    assert all(i["location"]["lines"]["begin"] >= 1 for i in issues)


def test_markdown_and_html_render_paths_and_grade():
    report = scan_fixture("chain")
    md = emit_markdown(report)
    assert "Attack paths" in md and "(grade F)" in md
    html = emit_html(report)
    assert 'class="chain"' in html and 'class="grade">F<' in html
    assert "<script" not in html


def test_markdown_and_html_render_baseline(tmp_path):
    write_tree(tmp_path, {".github/workflows/a.yml": VULN})
    first = scan(tmp_path, ScanConfig(), now=FIXED_NOW)
    report = scan(
        tmp_path,
        ScanConfig(baseline=frozenset(f.fingerprint for f in first.findings)),
        now=FIXED_NOW,
    )
    assert "accepted by the baseline" in emit_markdown(report)
    assert "Accepted by baseline" in emit_html(report)


def test_fixture_dir_exists():
    assert (FIXTURES / "chain").is_dir()


def test_every_check_has_a_fix_line():
    from pipeward.rules.catalog import CHECKS, FIXES

    assert set(FIXES) == {c.kind for c in CHECKS}
    assert all(len(v) > 20 for v in FIXES.values())


def test_explain_prints_how_to_fix(capsys):
    from pipeward.cli import main

    assert main(["explain", "pwn-request"]) == 0
    assert "How to fix: Build and test PR code" in capsys.readouterr().out

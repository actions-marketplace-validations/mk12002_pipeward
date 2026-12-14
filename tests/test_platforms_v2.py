"""Parsers added or extended in 0.2.0: Azure Pipelines, Forgejo/Gitea, composite
actions, GitLab include:, Jenkins @Library, and if:-aware job reachability."""

from __future__ import annotations

import pytest
from conftest import FIXTURES, scan_fixture

from portcullis.core.models import Step, UsesRef
from portcullis.platforms import ALL_PLATFORMS
from portcullis.platforms.azure_pipelines import AzurePipelinesPlatform, is_self_hosted_pool
from portcullis.platforms.github_actions import (
    GitHubActionsPlatform,
    checkout_protection,
    condition_events,
    condition_guard,
    is_unsound_condition,
    split_top_level,
)
from portcullis.platforms.gitlab_ci import GitLabCIPlatform
from portcullis.platforms.jenkins import JenkinsPlatform

GH = GitHubActionsPlatform()


# -- file matching ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "path,platform",
    [
        (".github/workflows/ci.yml", "github"),
        ("action.yml", "github"),
        ("sub/dir/action.yaml", "github"),
        (".forgejo/workflows/ci.yaml", "forgejo"),
        (".gitea/workflows/ci.yml", "gitea"),
        ("azure-pipelines.yml", "azure"),
        ("ci/azure-pipelines.release.yaml", "azure"),
        (".azure-pipelines/build.yml", "azure"),
        (".gitlab-ci.yml", "gitlab"),
        ("Jenkinsfile.release", "jenkins"),
    ],
)
def test_platform_matching(path, platform):
    matched = [name for name, p in ALL_PLATFORMS.items() if p.matches(path)]
    assert matched[0] == platform


def test_unrelated_files_match_nothing():
    for path in ("README.md", "docs/azure.yml", ".github/dependabot.yml", "workflows/x.yml"):
        assert not any(p.matches(path) for p in ALL_PLATFORMS.values()), path


# -- Azure ------------------------------------------------------------------------------


def test_azure_fixture_structure():
    text = (FIXTURES / "azure" / "azure-pipelines.yml").read_text(encoding="utf-8")
    p = AzurePipelinesPlatform().parse(text, "azure-pipelines.yml")
    assert p.platform == "azure"
    names = [j.name for j in p.jobs]
    assert names == ["build.validate", "build.ship"]
    validate, ship = p.jobs
    assert is_self_hosted_pool(validate) and not is_self_hosted_pool(ship)
    assert validate.images[0].image == "example.com/builder:latest"
    runs = [s.run for s in validate.steps if s.run]
    assert any("SourceBranchName" in r for r in runs)
    assert any("curl" in r for r in runs), "Bash@3 inline script becomes a run step"
    assert ship.steps and ship.steps[0].run, "deployment lifecycle steps are flattened"
    assert {t.event for t in p.triggers} == {"push", "pr"}
    assert p.includes[0].kind == "repository" and p.includes[0].ref == "refs/heads/main"
    assert p.env_line == 10


def test_azure_pr_none_and_top_level_steps():
    text = "trigger: none\npr: none\nsteps:\n  - script: echo hi\n"
    p = AzurePipelinesPlatform().parse(text, "azure-pipelines.yml")
    assert p.triggers == []
    assert p.jobs[0].name == "pipeline" and p.jobs[0].steps[0].run == "echo hi"


def test_azure_variables_list_form_and_pool_string():
    text = (
        "variables:\n  - name: API_TOKEN\n    value: x\n  - group: shared\n"
        "pool: Default\njobs:\n  - job: a\n    steps:\n      - pwsh: Write-Host hi\n"
    )
    p = AzurePipelinesPlatform().parse(text, "azure-pipelines.yml")
    assert p.env == {"API_TOKEN": "x"}
    assert p.jobs[0].runs_on == ["pool:Default"]
    assert p.jobs[0].steps[0].shell == "pwsh"


# -- composite actions & Forgejo --------------------------------------------------------


def test_composite_action_parsed_as_single_job():
    text = (FIXTURES / "chain/.github/actions/notify/action.yml").read_text(encoding="utf-8")
    p = GH.parse(text, ".github/actions/notify/action.yml")
    assert p.flavor == "composite-action"
    assert list(p.inputs) == ["branch"]
    assert len(p.jobs) == 1 and p.jobs[0].steps[0].shell == "bash"
    assert "permissions" not in p.capabilities


def test_non_composite_action_metadata_is_not_an_error():
    p = GH.parse("name: x\nruns:\n  using: node20\n  main: index.js\n", "action.yml")
    assert p.jobs[0].steps == []
    p2 = GH.parse("name: no runs\n", "action.yml")
    assert p2.jobs == [] and p2.warnings


def test_docker_action_image_captured():
    p = GH.parse("runs:\n  using: docker\n  image: docker://alpine:latest\n", "action.yml")
    assert p.jobs[0].images[0].image == "alpine:latest"


def test_forgejo_flavor_runs_github_rules(tmp_path):
    from conftest import scan_tree

    report = scan_tree(
        tmp_path,
        {
            ".forgejo/workflows/ci.yml": (
                "on: pull_request_target\npermissions: {}\njobs:\n  x:\n    runs-on: docker\n"
                '    steps:\n      - run: echo "${{ github.event.pull_request.title }}"\n'
            )
        },
    )
    assert report.platforms == ["forgejo"]
    assert "expression-injection" in {f.kind for f in report.findings}


# -- GitLab / Jenkins external config ----------------------------------------------------


def test_gitlab_include_shapes():
    text = (
        "include:\n"
        "  - local: /ci/a.yml\n"
        "  - https://example.com/raw.yml\n"
        "  - remote: https://example.com/b.yml\n"
        "  - project: g/p\n    ref: main\n    file: /x.yml\n"
        "  - component: example.com/g/c/build@1.2.3\n"
        "  - template: Auto-DevOps.gitlab-ci.yml\n"
        "job:\n  script: [echo hi]\n"
    )
    p = GitLabCIPlatform().parse(text, ".gitlab-ci.yml")
    got = [(i.kind, i.ref) for i in p.includes]
    assert got == [
        ("local", None),
        ("remote", None),
        ("remote", None),
        ("project", "main"),
        ("component", "1.2.3"),
        ("template", None),
    ]
    assert p.includes[3].line == 5


def test_gitlab_single_string_include():
    p = GitLabCIPlatform().parse("include: /ci/a.yml\njob:\n  script: [echo]\n", ".gitlab-ci.yml")
    assert p.includes[0].kind == "local"


def test_jenkins_libraries():
    text = (
        "@Library('a') _\n@Library(['b@main', 'c@v1.2.3']) _\n"
        "library 'd@0123456789abcdef0123456789abcdef01234567'\n"
        "pipeline {\n  agent any\n  stages { stage('x') { steps { sh 'echo hi' } } }\n}\n"
    )
    p = JenkinsPlatform().parse(text, "Jenkinsfile")
    assert [(i.target, i.ref, i.line) for i in p.includes] == [
        ("a", None, 1),
        ("b", "main", 2),
        ("c", "v1.2.3", 2),
        ("d", "0123456789abcdef0123456789abcdef01234567", 3),
    ]


# -- conditions & reachability -----------------------------------------------------------


def test_split_top_level_respects_parens_and_strings():
    assert split_top_level("a && (b || c) && 'x && y'", "&&") == ["a", "(b || c)", "'x && y'"]


@pytest.mark.parametrize(
    "cond,unsound",
    [
        ("github.actor == 'x'", False),
        ("${{ github.actor == 'x' }}", False),
        ("${{ a }} && ${{ b }}", True),
        ("${{ github.actor == 'x' }}\n", True),
        ("x ${{ a }}", True),
        (None, False),
    ],
)
def test_unsound_condition_detection(cond, unsound):
    assert is_unsound_condition(cond) is unsound


def test_condition_events():
    all_events = {"push", "pull_request_target", "schedule"}
    assert condition_events("github.event_name == 'push'", all_events) == {"push"}
    assert condition_events(
        "${{ github.event_name == 'push' || github.event_name == 'schedule' }}", all_events
    ) == {"push", "schedule"}
    assert condition_events("github.event_name != 'pull_request_target'", all_events) == {
        "push",
        "schedule",
    }
    assert condition_events("success() && github.event_name == 'push'", all_events) == {"push"}
    assert condition_events("github.event_name == 'push' || always()", all_events) is None
    assert condition_events("|", all_events) is None


def test_condition_guards():
    assert "same-repository" in condition_guard(
        "github.event.pull_request.head.repo.full_name == github.repository"
    )
    assert "association" in condition_guard(
        'contains(fromJSON(\'["OWNER","MEMBER"]\'), github.event.comment.author_association)'
    )
    assert "actor gate" in condition_guard("github.actor == 'release-bot-human'")
    assert condition_guard("github.actor == 'dependabot[bot]'") == ""  # spoofable: not a guard
    # an || alternative can bypass the guard
    assert (
        condition_guard(
            "github.event.pull_request.head.repo.full_name == github.repository || always()"
        )
        == ""
    )
    # an unsound (always-true) condition guards nothing
    assert condition_guard("${{ github.event.pull_request.head.repo.fork == false }}\n") == ""


def _wf(jobs: str) -> str:
    return "on: [push, pull_request_target]\npermissions: {}\njobs:\n" + jobs


def test_event_filter_removes_reachability():
    p = GH.parse(
        _wf(
            "  a:\n    if: github.event_name == 'push'\n    runs-on: ubuntu-latest\n"
            "    steps: [{run: echo}]\n"
            "  b:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n"
        ),
        ".github/workflows/x.yml",
    )
    a, b = p.jobs
    assert not a.reachable_from_untrusted and a.events == frozenset({"push"})
    assert b.reachable_from_untrusted and b.events is None


def test_guard_and_needs_propagation():
    p = GH.parse(
        _wf(
            "  gate:\n"
            "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
            "    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n"
            "  after:\n    needs: gate\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n"
            "  always_after:\n    needs: [gate]\n    if: always()\n    runs-on: ubuntu-latest\n"
            "    steps: [{run: echo}]\n"
        ),
        ".github/workflows/x.yml",
    )
    gate, after, always_after = p.jobs
    assert gate.guard and not gate.reachable_from_untrusted
    assert after.guard, "a skipped dependency skips its dependents"
    assert always_after.reachable_from_untrusted, "always() runs regardless of the guard"


def test_needs_cycle_does_not_hang():
    p = GH.parse(
        _wf(
            "  a:\n    needs: b\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n"
            "  b:\n    needs: a\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n"
        ),
        ".github/workflows/x.yml",
    )
    assert len(p.jobs) == 2


def test_runs_on_mapping_and_group():
    p = GH.parse(
        _wf(
            "  a:\n    runs-on:\n      group: big\n      labels: [linux]\n    steps: [{run: echo}]\n"
        ),
        ".github/workflows/x.yml",
    )
    assert p.jobs[0].runs_on == ["linux", "group:big"]


# -- checkout protection matrix ----------------------------------------------------------


def _co(version: str | None, comment: str = "") -> Step:
    return Step(
        name="co",
        line=1,
        key_path="s",
        uses=UsesRef(
            raw=f"actions/checkout@{version}",
            name="actions/checkout",
            version=version,
            line=1,
            comment=comment,
        ),
    )


@pytest.mark.parametrize(
    "version,comment,expected",
    [
        ("v7", "", "protected"),
        ("v7.0.1", "", "protected"),
        ("v4", "", "protected"),
        ("v4.4.0", "", "protected"),
        ("v4.3.1", "", "unprotected"),
        ("v6.0.2", "", "unprotected"),
        ("v6.1.0", "", "protected"),
        ("v2.7.0", "", "unprotected"),
        ("v1", "", "unprotected"),
        ("main", "", "unknown"),
        ("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1", "protected"),
        ("b4ffde65f46336ab88eb53be808477a3936bae11", "v4.1.1", "unprotected"),
        ("b4ffde65f46336ab88eb53be808477a3936bae11", "", "unknown"),
    ],
)
def test_checkout_protection(version, comment, expected):
    assert checkout_protection(_co(version, comment)) == expected


def test_uses_comment_captured():
    report = scan_fixture("chain", platforms=frozenset({"github"}))
    assert report.files_scanned

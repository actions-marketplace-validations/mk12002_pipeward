"""Regression tests for bugs found in the 0.2.0 gap audit, and unit tests for
branches that had no coverage (parsers, autofix edge cases, helpers)."""

from __future__ import annotations

import pytest
from conftest import kinds, scan_tree

from pipeward.core.engine import _excluded
from pipeward.core.models import Step, UsesRef
from pipeward.fix import fix_text
from pipeward.platforms.azure_pipelines import AzurePipelinesPlatform
from pipeward.platforms.base import ParseError
from pipeward.platforms.github_actions import (
    GitHubActionsPlatform,
    checkout_protection,
    condition_events,
    is_self_hosted,
    publishes,
    uses_cache,
)
from pipeward.platforms.gitlab_ci import GitLabCIPlatform

WF = ".github/workflows/a.yml"
HEAD = (
    "on: pull_request\npermissions: {contents: read}\njobs:\n  t:\n"
    "    runs-on: ubuntu-latest\n    steps:\n"
)


def _step(uses: str, with_: dict | None = None, comment: str = "") -> Step:
    name, _, version = uses.partition("@")
    return Step(
        name="s",
        line=1,
        key_path="jobs.t.steps[0]",
        uses=UsesRef(raw=uses, name=name, version=version or None, line=1, comment=comment),
        with_=with_ or {},
    )


# -- autofix -------------------------------------------------------------------------


CHECKOUT_WITH_BLOCK = (
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
    "        with:\n          fetch-depth: 0\n"
)


def test_fix_inserts_into_existing_with_block():
    r = fix_text(HEAD + CHECKOUT_WITH_BLOCK, WF)
    assert r.applied == ["credential-persistence@7"]
    assert "        with:\n          persist-credentials: false\n          fetch-depth: 0\n" in (
        r.fixed
    )


def test_fix_preserves_crlf_line_endings():
    text = (HEAD + CHECKOUT_WITH_BLOCK).replace("\n", "\r\n")
    r = fix_text(text, WF)
    assert r.applied
    assert r.fixed.count("\n") == r.fixed.count("\r\n"), "every line keeps CRLF"
    # only the inserted line differs
    assert len(r.fixed.splitlines()) == len(text.splitlines()) + 1


def test_fix_preserves_missing_final_newline_and_unchanged_files():
    text = (HEAD + CHECKOUT_WITH_BLOCK).rstrip("\n")
    assert not fix_text(text, WF).fixed.endswith("\n")
    clean = HEAD + "      - run: echo ok\n"
    r = fix_text(clean, WF)
    assert r.fixed == clean and not r.changed


def test_fix_reuses_existing_env_block_and_avoids_name_clash():
    step = (
        "      - name: x\n        env:\n          PULL_REQUEST_TITLE: other\n"
        '        run: echo "${{ github.event.pull_request.title }}"\n'
    )
    fixed = fix_text(HEAD + step, WF).fixed
    assert "PULL_REQUEST_TITLE_VALUE: ${{ github.event.pull_request.title }}" in fixed
    assert "PULL_REQUEST_TITLE: other" in fixed
    assert 'echo "${PULL_REQUEST_TITLE_VALUE}"' in fixed


def test_fix_replaces_every_occurrence_in_a_block_scalar():
    step = (
        "      - run: |\n"
        '          echo "${{ github.event.pull_request.title }}"\n'
        '          echo "${{ github.event.pull_request.title }}" "${{ github.head_ref }}"\n'
    )
    fixed = fix_text(HEAD + step, WF).fixed
    assert "${{ github.event.pull_request.title }}\n" in fixed  # only in env:
    assert fixed.count("${PULL_REQUEST_TITLE}") == 2 and "${GITHUB_HEAD_REF}" in fixed
    assert "GITHUB_HEAD_REF:" not in fixed  # built-in, never redefined


def test_fix_leaves_compound_expressions_to_a_human():
    step = "      - run: echo \"${{ github.event.pull_request.title || 'x' }}\"\n"
    r = fix_text(HEAD + step, WF)
    assert not r.applied and r.skipped == ["expression-injection@7"]


# -- exclude globs -------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern,path,hit",
    [
        ("./.github/**", ".github/workflows/a.yml", True),
        ("./.github/**", "github/a.yml", False),
        ("././vendor/", "vendor/x.yml", True),
    ],
)
def test_exclude_strips_only_the_dot_slash_prefix(pattern, path, hit):
    assert _excluded(path, (pattern,)) is hit


# -- GitHub Actions ------------------------------------------------------------------


def test_action_names_are_case_insensitive(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            WF: (
                "on: pull_request_target\npermissions: {contents: read}\njobs:\n  t:\n"
                "    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: Actions/Checkout@v2.7.0\n        with:\n"
                "          ref: ${{ github.event.pull_request.head.sha }}\n"
            )
        },
    )
    ks = kinds(r)
    assert "pwn-request" in ks
    assert "unpinned-first-party" in ks and "unpinned-third-party" not in ks


def test_trusted_prefix_is_case_insensitive(tmp_path):
    files = {WF: HEAD + "      - uses: My-Org/tool@v1\n"}
    r = scan_tree(tmp_path, files, trusted_action_prefixes=("my-org/",))
    assert "unpinned-first-party" in kinds(r)


def test_publish_detection_ignores_build_only_steps():
    from pipeward.core.models import Job

    build_only = Job(name="b", line=1, key_path="jobs.b")
    build_only.steps = [_step("docker/build-push-action@v6", {"push": False})]
    assert not publishes(build_only)
    build_only.steps = [_step("docker/build-push-action@v6", {"push": "true"})]
    assert publishes(build_only)
    build_only.steps = [_step("changesets/action@v1", {})]
    assert not publishes(build_only)
    build_only.steps = [_step("changesets/action@v1", {"publish": "pnpm release"})]
    assert publishes(build_only)


def test_parser_edge_shapes():
    gh = GitHubActionsPlatform()
    p = gh.parse(
        "on: 5\nenv:\n  ACTIONS_STEP_DEBUG: true\njobs:\n  bad: [1]\n"
        "  t:\n    runs-on: {group: big, labels: self-hosted}\n"
        "    container: node:20\n"
        "    services:\n      db:\n        image: postgres:16\n"
        "    steps: [{run: echo ok}]\n  u:\n    runs-on: ubuntu-latest\n"
        "    container: {image: 'redis:latest'}\n    steps: [{run: echo ok}]\n",
        WF,
    )
    assert "unrecognized 'on:' shape" in p.warnings
    assert any("not a mapping" in w for w in p.warnings)
    assert p.env_line == 2
    t, u = p.jobs
    assert t.runs_on == ["group:big", "self-hosted"] or "self-hosted" in t.runs_on
    assert {i.image for i in t.images} == {"node:20", "postgres:16"}
    assert [i.image for i in u.images] == ["redis:latest"]


def test_debug_logging_at_workflow_level_points_at_env(tmp_path):
    r = scan_tree(
        tmp_path,
        {WF: "on: push\npermissions: {}\nenv:\n  ACTIONS_STEP_DEBUG: true\njobs: {}\n"},
    )
    (f,) = [f for f in r.findings if f.kind == "debug-logging"]
    assert f.line == 3


def test_condition_events_parenthesized_and_needs_intersection(tmp_path):
    assert condition_events("${{ ((github.event_name == 'push')) }}", {"push", "issues"}) == {
        "push"
    }
    r = scan_tree(
        tmp_path,
        {
            WF: (
                "on: [pull_request_target, push, issues]\npermissions: {}\njobs:\n"
                "  a:\n    if: github.event_name == 'push' || github.event_name == 'issues'\n"
                "    runs-on: ubuntu-latest\n    steps: [{run: echo a}]\n"
                "  b:\n    needs: a\n    if: github.event_name != 'issues'\n"
                "    runs-on: ubuntu-latest\n    steps: [{run: echo b}]\n"
            )
        },
    )
    b = next(j for j in r_pipeline_jobs(tmp_path) if j.name == "b")
    assert b.events == frozenset({"push"})
    assert r.findings is not None


def r_pipeline_jobs(root):
    text = (root / WF).read_text(encoding="utf-8")
    return GitHubActionsPlatform().parse(text, WF).jobs


def test_checkout_protection_edges():
    assert checkout_protection(_step("actions/checkout@" + "a" * 40)) == "unknown"
    assert checkout_protection(_step("actions/checkout@" + "a" * 40, comment="v4.4.0")) == (
        "protected"
    )
    assert checkout_protection(_step("actions/checkout@v4.3.1")) == "unprotected"
    assert checkout_protection(_step("example/other@v1")) == "unknown"


def test_cache_and_runner_helpers():
    assert uses_cache(_step("actions/setup-go@v5"))  # caches by default
    assert not uses_cache(_step("actions/setup-python@v5"))
    assert not uses_cache(_step("actions/setup-python@v5", {"cache": "false"}))
    assert uses_cache(_step("actions/setup-node@v4", {"cache": "npm"}))
    from pipeward.core.models import Job

    job = Job(name="j", line=1, key_path="jobs.j", runs_on=["group:larger", "${{ matrix.os }}"])
    assert not is_self_hosted(job)
    job.runs_on = ["my-linux-box"]
    assert is_self_hosted(job)


# -- GitLab CI -----------------------------------------------------------------------


MR_JOB = '  script: [echo "$CI_MERGE_REQUEST_TITLE"]\n'


@pytest.mark.parametrize(
    "doc,reachable",
    [
        ("lint:\n  only:\n    refs: [merge_requests]\n" + MR_JOB, True),
        ("lint:\n  only: merge_requests\n" + MR_JOB, True),
        ("lint:\n  only: [main]\n" + MR_JOB, False),
        (
            "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == 'merge_request_event'\n"
            "lint:\n  rules:\n    - when: always\n" + MR_JOB,
            True,
        ),
        (
            "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == 'merge_request_event'\n"
            "lint:\n  rules:\n    - if: $CI_COMMIT_TAG\n" + MR_JOB,
            False,
        ),
        (
            "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == 'merge_request_event'\n"
            "lint:\n  rules:\n    - when: never\n" + MR_JOB,
            False,
        ),
    ],
)
def test_gitlab_mr_reachability_forms(doc, reachable):
    (job,) = GitLabCIPlatform().parse(doc, ".gitlab-ci.yml").jobs
    assert job.reachable_from_untrusted is reachable


def test_gitlab_images_and_services():
    p = GitLabCIPlatform().parse(
        "image: {name: 'python:latest'}\nservices: ['redis:7', {name: 'postgres:16'}]\n"
        "test:\n  script: [pytest]\n",
        ".gitlab-ci.yml",
    )
    assert {i.image for i in p.jobs[0].images} == {"python:latest", "redis:7", "postgres:16"}
    with pytest.raises(ParseError):
        GitLabCIPlatform().parse("- a\n", ".gitlab-ci.yml")


# -- Azure Pipelines -----------------------------------------------------------------


def test_azure_parser_edges():
    az = AzurePipelinesPlatform()
    with pytest.raises(ParseError):
        az.parse("- a\n", "azure-pipelines.yml")
    p = az.parse(
        "resources:\n  repositories:\n    - repository: self\n      type: self\n"
        "    - {repository: tmpl, type: git, name: org/tmpl}\n"
        "extends:\n  template: build.yml@tmpl\n"
        "stages:\n  - 1\n  - stage: s\n    jobs:\n      - 2\n"
        "      - job: j\n        pool: {name: Default}\n"
        "        container: {image: 'ubuntu:latest'}\n        steps: [3, {script: echo hi}]\n"
        "      - deployment: d\n        pool: {vmImage: ubuntu-latest}\n"
        "        strategy:\n          runOnce:\n            deploy:\n"
        "              steps: [{script: echo deploy}]\n          other: 1\n",
        "azure-pipelines.yml",
    )
    assert [i.target for i in p.includes] == ["org/tmpl"]
    assert any("build.yml@tmpl" in w for w in p.warnings)
    j, d = p.jobs
    assert j.runs_on == ["pool:Default"] and [i.image for i in j.images] == ["ubuntu:latest"]
    assert [s.run for s in j.steps] == ["echo hi"]
    assert d.runs_on == ["ubuntu-latest"] and [s.run for s in d.steps] == ["echo deploy"]


# -- taint, capabilities and emitters ------------------------------------------------


def test_capabilities_cache_publish_and_whole_secrets_context(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            WF: (
                "on: pull_request_target\npermissions: {contents: write}\njobs:\n  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    env: {TITLE: '${{ github.event.pull_request.title }}'}\n"
                "    cache-mode: write\n"
                "    steps:\n      - uses: actions/cache@v4\n        with: {path: x, key: k}\n"
                "      - id: files\n        uses: tj-actions/changed-files@v45\n"
                '      - run: echo "$TITLE"\n'
                '      - run: echo "${{ steps.files.outputs.all_changed_files }}"\n'
                "      - env:\n          ALL: ${{ toJSON(secrets) }}\n        run: npm publish\n"
            )
        },
    )
    ks = kinds(r)
    # routing through env: and quoting is the safe pattern - not an injection
    injected = {f.line for f in r.findings if f.kind.endswith("injection")}
    assert 13 not in injected and 14 in injected  # line 14: tainted action output
    assert {"indirect-injection", "cache-poisoning", "overprovisioned-secrets"} <= ks
    (path,) = r.attack_paths
    assert path.title.endswith("-> secrets, write-token, cache, publish")
    assert any("every secret" in h.description for h in path.hops)


def test_outsiders_get_a_read_only_cache_unless_the_job_asks_for_more(tmp_path):
    def title(where: str, extra: str) -> str:
        text = (
            "on: pull_request_target\npermissions: {contents: write}\njobs:\n  t:\n"
            f"    runs-on: ubuntu-latest\n{extra}    steps:\n"
            "      - uses: actions/cache@v4\n        with: {path: x, key: k}\n"
            "      - run: echo ${{ github.event.pull_request.title }}\n"
        )
        (path,) = scan_tree(
            tmp_path / where / (extra.strip()[-5:] or "x"), {where: text}
        ).attack_paths
        return path.title

    assert "cache" not in title(".github/workflows/a.yml", "")
    assert "cache" not in title(".github/workflows/a.yml", "    cache-mode: read\n")
    assert "cache" in title(".github/workflows/a.yml", "    cache-mode: write\n")
    assert "cache" in title(".forgejo/workflows/a.yml", "")


def test_azure_template_variable_sink_and_no_pr_trigger(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            "azure-pipelines.yml": (
                "trigger: none\npr: none\npool: {name: Default}\nsteps:\n"
                "  - script: echo ${{ variables['Build.SourceBranchName'] }}\n"
            )
        },
    )
    assert "macro-injection" in kinds(r)
    assert "self-hosted-pr" not in kinds(r), "no PR trigger, so no PR-reachable runner"
    assert r.attack_paths == []


def test_emitters_list_suppressions_and_cap_attack_paths(tmp_path):
    from pipeward.emitters import emit_html, emit_markdown

    files = {
        f".github/workflows/w{i}.yml": (
            "on: pull_request_target\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - env:\n          T: ${{ secrets.FAKE_TOKEN }}\n"
            '        run: echo "${{ github.event.pull_request.title }}"\n'
        )
        for i in range(12)
    }
    files[".github/workflows/s.yml"] = (
        "on: push\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: example-org/tool@v1  # pipeward: ignore[unpinned-third-party]\n"
    )
    r = scan_tree(tmp_path, files)
    assert len(r.attack_paths) == 12 and r.suppressed
    md = emit_markdown(r)
    assert "…and 2 more" in md and "suppressed" in md.lower()
    html = emit_html(r)
    assert "s.yml" in html and "unpinned-third-party" in html


def test_html_headline_for_non_p0_report(tmp_path):
    from pipeward.emitters import emit_html

    r = scan_tree(tmp_path, {WF: HEAD + "      - uses: example-org/tool@v1\n"})
    assert r.priority_counts["P0"] == 0 and r.findings
    assert "Most urgent finding (P" in emit_html(r)


def test_jenkinsfile_without_stages_still_parses(tmp_path):
    r = scan_tree(
        tmp_path,
        {"Jenkinsfile": 'node {\n  sh "echo ${env.CHANGE_TITLE}"\n}\n'},
    )
    assert "groovy-interpolation" in kinds(r)

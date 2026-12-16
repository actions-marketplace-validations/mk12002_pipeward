"""Regressions found by running Pipeward on 30 real projects
(scripts/realworld_eval.py). Each test reproduces the shape that went wrong,
with inert content."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import FIXED_NOW, write_tree

from pipeward.core.engine import _ignored, _load_gitignore, discover_files, scan
from pipeward.core.models import ScanConfig
from pipeward.core.taint import _shell_var_occurrences
from pipeward.platforms.base import collect_yaml_notes, load_yaml
from pipeward.rules.secrets import _echo_reaches_log

INJECTABLE_WORKFLOW = (
    "on: issues\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
    '      - run: echo "${{ github.event.issue.title }}"\n'
)


def _scan(root: Path):
    return scan(root, ScanConfig(), now=FIXED_NOW)


# -- .gitignore: negation (nodejs/node) and canonical locations --------------------------


def test_gitignore_negation_reincludes_github_dir(tmp_path: Path):
    # nodejs/node ignores every dotfile, then re-includes .github with '!'.
    write_tree(
        tmp_path,
        {
            ".gitignore": ".*\n!.github\n!.gitignore\n",
            ".github/workflows/w.yml": INJECTABLE_WORKFLOW,
        },
    )
    assert ".github/workflows/w.yml" in _scan(tmp_path).files_scanned


def test_gitignore_cannot_hide_a_workflow_ci_would_run(tmp_path: Path):
    # A committed workflow runs whether or not .gitignore lists it, so a PR
    # adding '.github' to .gitignore must not hide it from the scan.
    write_tree(
        tmp_path,
        {
            ".gitignore": ".github\n.gitlab-ci.yml\nJenkinsfile\nazure-pipelines.yml\n",
            ".github/workflows/w.yml": INJECTABLE_WORKFLOW,
            ".gitlab-ci.yml": "j:\n  script: [echo hi]\n",
            "Jenkinsfile": "pipeline { agent any\n stages { stage('a') { steps { sh 'true' } } } }\n",
            "azure-pipelines.yml": "steps:\n  - script: echo hi\n",
        },
    )
    scanned = set(_scan(tmp_path).files_scanned)
    assert {
        ".github/workflows/w.yml",
        ".gitlab-ci.yml",
        "Jenkinsfile",
        "azure-pipelines.yml",
    } <= scanned


def test_gitignore_still_excludes_vendored_copies(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            ".gitignore": "node_modules/\nbuild/\n",
            "node_modules/pkg/.gitlab-ci.yml": "j:\n  script: [echo vendored]\n",
            "build/Jenkinsfile": "node { sh 'true' }\n",
            "src/Jenkinsfile": "node { sh 'true' }\n",
        },
    )
    files = discover_files(tmp_path)
    assert "src/Jenkinsfile" in files
    assert not [f for f in files if f.startswith(("node_modules/", "build/"))]


@pytest.mark.parametrize(
    ("rules", "path", "ignored"),
    [
        ("*.log\n", "a/b/debug.log", True),
        ("*.log\n!keep.log\n", "keep.log", False),
        ("/root-only.yml\n", "sub/root-only.yml", False),
        ("/root-only.yml\n", "root-only.yml", True),
        ("docs/\n", "docs/x.yml", True),
        ("docs/\n!docs/x.yml\n", "docs/x.yml", True),  # cannot re-include under an excluded dir
        ("**/gen/*.yml\n", "a/gen/x.yml", True),
        ("**/gen/*.yml\n", "gen/x.yml", True),
        ("# comment\n\n", "x.yml", False),
    ],
)
def test_gitignore_semantics(tmp_path: Path, rules: str, path: str, ignored: bool):
    (tmp_path / ".gitignore").write_text(rules, encoding="utf-8")
    assert _ignored(path, _load_gitignore(tmp_path)) is ignored


# -- duplicate YAML keys (inkscape) ------------------------------------------------------


def test_duplicate_keys_parse_and_the_last_value_wins():
    text = "job:\n  script: [echo safe]\n  script: [echo second]\n"
    with collect_yaml_notes() as notes:
        data = load_yaml(text, "x.yml")
    assert list(data["job"]["script"]) == ["echo second"]
    assert notes and "duplicate key 'script'" in notes[0]


def test_a_harmless_duplicate_cannot_hide_an_injectable_script(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            ".gitlab-ci.yml": "lint:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == 'merge_request_event'\n"
            "  script: [echo safe]\n"
            "  script: [echo $CI_MERGE_REQUEST_TITLE]\n"
        },
    )
    report = _scan(tmp_path)
    assert "variable-injection" in {f.kind for f in report.findings}
    assert any("duplicate key 'script'" in s["reason"] for s in report.skipped)


# -- GitLab local includes (gitlab-runner) -----------------------------------------------


def test_gitlab_local_includes_are_scanned_with_inherited_workflow(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            ".gitlab-ci.yml": "workflow:\n  rules:\n"
            "    - if: $CI_PIPELINE_SOURCE == 'merge_request_event'\n"
            "include:\n  - local: /.gitlab/ci/build.gitlab-ci.yml\n"
            "  - local: .gitlab/ci/more/*.yml\n"
            "  - local: ../outside.yml\n"
            "  - local: $DYNAMIC/x.yml\n",
            ".gitlab/ci/build.gitlab-ci.yml": "build:\n  script: [echo $CI_MERGE_REQUEST_TITLE]\n"
            "include:\n  - local: .gitlab/ci/nested.yml\n",
            ".gitlab/ci/nested.yml": "nested:\n  script: [echo hi]\n",
            ".gitlab/ci/more/a.yml": "a:\n  script: [echo a]\n",
            ".gitlab/ci/more/b.yml": "b:\n  script: [echo b]\n",
            ".gitlab/ci/unused.yml": "unused:\n  script: [echo $CI_MERGE_REQUEST_TITLE]\n",
        },
    )
    report = _scan(tmp_path)
    scanned = set(report.files_scanned)
    assert {
        ".gitlab-ci.yml",
        ".gitlab/ci/build.gitlab-ci.yml",
        ".gitlab/ci/nested.yml",
        ".gitlab/ci/more/a.yml",
        ".gitlab/ci/more/b.yml",
    } <= scanned
    assert ".gitlab/ci/unused.yml" not in scanned  # not included → not run by GitLab
    injection = [f for f in report.findings if f.kind == "variable-injection"]
    assert [f.file_path for f in injection] == [".gitlab/ci/build.gitlab-ci.yml"]
    assert injection[0].untrusted_reachable  # inherited the root's MR workflow rule
    assert any(s["reason"].startswith("linked: included by") for s in report.skipped)


def test_gitlab_include_cycle_terminates(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            ".gitlab-ci.yml": "include: [{local: a.yml}]\nroot:\n  script: [echo r]\n",
            "a.yml": "include: [{local: b.yml}]\na:\n  script: [echo a]\n",
            "b.yml": "include: [{local: a.yml}, {local: .gitlab-ci.yml}]\nb:\n  script: [echo b]\n",
        },
    )
    assert sorted(_scan(tmp_path).files_scanned) == [".gitlab-ci.yml", "a.yml", "b.yml"]


# -- Azure pipelines outside the conventional file name (vscode, dotnet) ----------------

AZURE_TEMPLATE = """parameters:
  - name: os
    type: string
jobs:
  - job: build_${{ parameters.os }}
    pool:
      vmImage: ubuntu-latest
    steps:
      - script: echo $(System.PullRequest.SourceBranch)
"""


def test_azure_pipelines_in_conventional_directories_are_sniffed(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            "build/azure-pipelines/product-build.yml": AZURE_TEMPLATE,
            "eng/pipelines/runtime.yml": AZURE_TEMPLATE,
            ".pipelines/ci.yml": "trigger: [main]\nsteps:\n  - task: Npm@1\n",
            # same directories, not Azure: a Concourse pipeline and plain config
            "ci/pipelines/concourse.yml": "jobs:\n- name: unit\n  plan:\n  - get: repo\n",
            "eng/pipelines/settings.yml": "retries: 3\nowner: team\n",
        },
    )
    scanned = set(_scan(tmp_path).files_scanned)
    assert {
        "build/azure-pipelines/product-build.yml",
        "eng/pipelines/runtime.yml",
        ".pipelines/ci.yml",
    } <= scanned
    assert "ci/pipelines/concourse.yml" not in scanned
    assert "eng/pipelines/settings.yml" not in scanned


# -- false positives ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "logged"),
    [
        ('echo "$REGISTRY_PASSWORD" | docker login --password-stdin', False),
        ('printf "%s" "$GH_TOKEN" | gh auth login --with-token', False),
        ('echo "$PASSWORD" > creds.txt', False),
        ('echo "$PASSWORD" >> creds.txt', False),
        ('echo "$PASSWORD"', True),
        ('echo "$PASSWORD" | tee out.txt', True),
        ('echo "$PASSWORD" >&2', True),
        ('echo "$PASSWORD" >> /dev/stdout', True),
        ('echo "a|b $PASSWORD"', True),
        ("echo $PASSWORD || true", True),
        ("echo $PASSWORD && curl -s x | sh", True),
    ],
)
def test_secret_echo_only_counts_when_it_reaches_the_log(line: str, logged: bool):
    assert _echo_reaches_log(line) is logged


def test_password_stdin_pattern_is_not_reported(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            ".gitlab-ci.yml": "push:\n  script:\n"
            '    - echo "${CI_REGISTRY_PASSWORD}" | docker login -u u --password-stdin r\n'
            '    - echo "${CI_REGISTRY_PASSWORD}"\n'
        },
    )
    echoed = [f for f in _scan(tmp_path).findings if f.kind == "secret-echoed"]
    assert [f.line for f in echoed] == [4]


@pytest.mark.parametrize(
    ("line", "safe"),
    [
        ("echo $CI_COMMIT_REF_NAME", [False]),
        ('echo "$CI_COMMIT_REF_NAME"', [True]),
        ("echo '$CI_COMMIT_REF_NAME'", []),
        ("if [[ $CI_COMMIT_REF_NAME =~ ^v ]]; then echo ${CI_COMMIT_REF_NAME}; fi", [True, False]),
        ("[ $CI_COMMIT_REF_NAME = x ]", [False]),  # single brackets do split
        ('echo "$CI_COMMIT_REF_NAMEX"', []),
    ],
)
def test_shell_expansion_safety(line: str, safe: list[bool]):
    assert _shell_var_occurrences(line, "CI_COMMIT_REF_NAME") == safe


def test_image_variables_are_resolved_before_judging(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            ".gitlab-ci.yml": "variables:\n  PINNED: alpine@sha256:"
            + "a" * 64
            + "\n  FLOATING: alpine\n  NESTED:\n    value: alpine:3.20\n"
            "a:\n  image: $PINNED\n  script: [echo]\n"
            "b:\n  image: ${FLOATING}\n  script: [echo]\n"
            "c:\n  image: $NESTED\n  script: [echo]\n"
            "d:\n  image: $DEFINED_IN_PROJECT_SETTINGS\n  script: [echo]\n"
        },
    )
    images = {f.job_name: f.kind for f in _scan(tmp_path).findings if f.kind.startswith("image-")}
    assert images == {"b": "image-mutable-latest", "c": "image-pinned-tag"}


def test_several_merge_keys_apply_in_order_like_gitlab(tmp_path: Path):
    # fdroidserver: `<<: *rules` then `<<: *apt` on one job; ruamel refused it.
    data = load_yaml(
        "a: &a {x: 1, y: 1}\nb: &b {y: 2, z: 2}\njob:\n  <<: *a\n  <<: *b\n  w: 0\n", "t.yml"
    )
    assert dict(data["job"]) == {"w": 0, "x": 1, "y": 2, "z": 2}
    write_tree(
        tmp_path,
        {
            ".gitlab-ci.yml": ".mr: &mr\n  rules:\n"
            "    - if: $CI_PIPELINE_SOURCE == 'merge_request_event'\n"
            ".img: &img\n  image: alpine:3.20\n"
            "lint:\n  <<: *mr\n  <<: *img\n  script: [echo $CI_MERGE_REQUEST_TITLE]\n"
        },
    )
    report = _scan(tmp_path)
    assert not [s for s in report.skipped if "parse error" in s["reason"]]
    injection = [f for f in report.findings if f.kind == "variable-injection"]
    assert injection and injection[0].untrusted_reachable


def test_agentless_server_pool_is_not_self_hosted(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            "azure-pipelines.yml": "pr: [main]\njobs:\n"
            "  - job: gate\n    pool: server\n    steps: []\n"
            "  - job: hosted\n    pool: {name: Azure Pipelines}\n    steps:\n      - script: echo\n"
            "  - job: own\n    pool: MyAgents\n    steps:\n      - script: echo\n"
        },
    )
    flagged = {f.job_name for f in _scan(tmp_path).findings if f.kind == "self-hosted-pr"}
    assert flagged == {"own"}


@pytest.mark.parametrize(
    ("key", "skipped"),
    [
        ("ARTIFACT_NAME", True),
        ("AppRegistrationClientId", True),
        ("CLIENT_ID", True),
        ("GODEBUG", True),
        ("managedGenericTestArtifactName", True),
        ("API_TOKEN", False),
        ("DEPLOY_KEY", False),
        ("dockerPassword", False),
        ("Android", False),  # ends in "id" but is one word
        ("CACHE_SALT", False),
    ],
)
def test_identifier_shaped_keys_are_not_entropy_scanned(key: str, skipped: bool):
    from pipeward.rules.common import is_non_secret_key

    assert is_non_secret_key(key) is skipped


def test_paths_filter_booleans_are_not_tainted_but_file_lists_are(tmp_path: Path):
    # hashicorp/terraform: `${{ steps.f.outputs.changes }}` is "true"/"false".
    write_tree(
        tmp_path,
        {
            ".github/workflows/w.yml": "on: pull_request_target\npermissions: {}\njobs:\n"
            "  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: dorny/paths-filter@" + "a" * 40 + "\n        id: f\n"
            "        with: {filters: 'src: [src/**]', list-files: shell}\n"
            "      - run: echo ${{ steps.f.outputs.src }} ${{ steps.f.outputs.src_count }}\n"
            "      - run: echo ${{ steps.f.outputs.src_files }}\n"
        },
    )
    lines = [f.line for f in _scan(tmp_path).findings if f.kind == "indirect-injection"]
    assert lines == [11]


def test_reading_pr_history_is_not_a_checkout(tmp_path: Path):
    # facebook/react: `git fetch origin` plus `git show <head_sha>` reads a
    # commit message; no PR code enters the workspace.
    head = "${{ github.event.workflow_run.head_sha }}"
    write_tree(
        tmp_path,
        {
            ".github/workflows/w.yml": "on:\n  workflow_run:\n    workflows: [b]\n"
            "    types: [completed]\npermissions: {}\njobs:\n  j:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: |\n          git fetch origin --quiet\n"
            f"          git show {head} --no-patch\n"
            "      - run: |\n"
            f"          git fetch origin {head}\n          git checkout FETCH_HEAD\n"
        },
    )
    pwn = [f.line for f in _scan(tmp_path).findings if f.kind == "pwn-request"]
    assert pwn == [13]


def test_multiline_vault_mappings_are_not_secrets_but_pem_keys_are():
    from pipeward.rules.common import looks_high_entropy

    vault = "GH_APP_ID=github-app:app-id\nGH_APP_PRIVATE_KEY=github-app:private-key-Zq8x\n"
    assert not looks_high_entropy(vault)
    pem = (
        "-----BEGIN "
        + "OPENSSH PRIVATE KEY-----\nAAAAfakefixture\n-----END OPENSSH PRIVATE KEY-----"
    )
    assert looks_high_entropy(pem)


def test_exposures_alone_do_not_corroborate_into_p0(tmp_path: Path):
    # grafana-style: an issues-triggered job holding secrets and OIDC, with no
    # way in for an attacker, is P1 (worth fixing), not a merge-blocking P0.
    base = (
        "on: issues\njobs:\n  notify:\n    runs-on: ubuntu-latest\n"
        "    permissions: {id-token: write}\n    steps:\n"
        "      - run: ./notify.sh\n        env: {TOKEN: '${{ secrets.BOT_TOKEN }}'}\n"
    )
    write_tree(tmp_path / "a", {".github/workflows/w.yml": base})
    assert {f.priority.name for f in _scan(tmp_path / "a").findings} <= {"P1", "P2", "P3"}
    foothold = base + '      - run: echo "${{ github.event.issue.title }}"\n'
    write_tree(tmp_path / "b", {".github/workflows/w.yml": foothold})
    p0 = {f.kind for f in _scan(tmp_path / "b").findings if f.priority.name == "P0"}
    assert {"expression-injection", "oidc-untrusted"} <= p0


@pytest.mark.parametrize(
    ("path_line", "has_path", "confidence"),
    [
        ("", True, "MEDIUM"),  # default: extracted into the workspace
        ("          path: ${{ runner.temp }}/pr\n", False, "LOW"),  # next.js / grafana
    ],
)
def test_artifacts_extracted_outside_the_workspace_are_data_not_code(
    tmp_path: Path, path_line: str, has_path: bool, confidence: str
):
    write_tree(
        tmp_path,
        {
            ".github/workflows/build.yml": "name: Build\non: pull_request\njobs:\n  b:\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
            "      - uses: actions/upload-artifact@" + "a" * 40 + "\n        with: {name: out}\n",
            ".github/workflows/use.yml": "on:\n  workflow_run:\n    workflows: [Build]\n"
            "    types: [completed]\npermissions: {contents: write}\njobs:\n  u:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/download-artifact@" + "b" * 40 + "\n        with:\n"
            "          name: out\n          run-id: ${{ github.event.workflow_run.id }}\n"
            + path_line
            + "      - run: ./scripts/publish.sh\n",
        },
    )
    report = _scan(tmp_path)
    assert bool(report.attack_paths) is has_path
    poisoning = [f for f in report.findings if f.kind == "artifact-poisoning"]
    assert [f.confidence.name for f in poisoning] == [confidence]


@pytest.mark.parametrize(
    ("trigger", "pr_checkout", "has_path"),
    [
        ("pull_request", False, True),  # the fork's workflow code builds the artifact
        ("pull_request_target", False, False),  # base-branch code builds it (pytorch)
        ("pull_request_target", True, True),  # ...unless it runs PR code first
    ],
)
def test_artifact_chain_origin(tmp_path: Path, trigger: str, pr_checkout: bool, has_path: bool):
    checkout = (
        "      - uses: actions/checkout@" + "c" * 40 + "\n"
        "        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n"
        if pr_checkout
        else ""
    )
    write_tree(
        tmp_path,
        {
            ".github/workflows/build.yml": f"name: Build\non: {trigger}\npermissions: {{}}\n"
            "jobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
            + checkout
            + "      - run: make\n"
            "      - uses: actions/upload-artifact@" + "a" * 40 + "\n        with: {name: out}\n",
            ".github/workflows/use.yml": "on:\n  workflow_run:\n    workflows: [Build]\n"
            "    types: [completed]\npermissions: {contents: write}\njobs:\n  u:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/download-artifact@" + "b" * 40 + "\n        with:\n"
            "          name: out\n          run-id: ${{ github.event.workflow_run.id }}\n"
            "      - run: ./scripts/publish.sh\n",
        },
    )
    chains = [p for p in _scan(tmp_path).attack_paths if "artifact" in p.title]
    assert bool(chains) is has_path

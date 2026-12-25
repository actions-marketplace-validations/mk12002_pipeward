"""Cases reported while writing the learning guide for 0.2.0."""

from __future__ import annotations

import pytest
from conftest import kinds, scan_tree

from pipeward.core.taint import expression_value_terms, github_untrusted_sources

WF = ".github/workflows/ci.yml"


@pytest.mark.parametrize(
    ("expr", "terms"),
    [
        ("github.event_name == 'push' && github.head_ref", ["github.head_ref"]),
        ("(github.event_name == 'push' && github.head_ref)", ["github.head_ref"]),
        ("a && github.head_ref || github.sha", ["github.head_ref", "github.sha"]),
        ("github.head_ref == 'main' && 'critical' || 'pr'", []),
        ("github.head_ref == 'main'", []),
        ("!github.head_ref", []),
        ("contains(github.head_ref, 'x')", []),
        ("contains(github.head_ref, 'x') && github.head_ref", ["github.head_ref"]),
        ("format('{0}-(', github.head_ref)", ["github.head_ref"]),
        ("toJSON(github.event_name == 'push' && github.head_ref)", ["github.head_ref"]),
        ("hashFiles(github.head_ref)", []),
        ("", []),
    ],
)
def test_expression_value_terms(expr, terms):
    assert expression_value_terms(expr) == terms


def test_condition_alone_is_not_a_source():
    assert github_untrusted_sources("github.head_ref == 'x' && github.sha || github.ref") == []


def _job(steps: str, extra: str = "", on: str = "pull_request_target") -> dict[str, str]:
    return {
        WF: f"on: {on}\npermissions:\n  contents: write\njobs:\n  build:\n"
        f"    runs-on: ubuntu-latest\n{extra}    steps:\n{steps}"
    }


def test_injection_behind_a_condition_is_reported(tmp_path):
    step = "      - run: echo ${{ github.event_name == 'x' && github.head_ref }}\n"
    assert "expression-injection" in kinds(scan_tree(tmp_path, _job(step)))


def test_merge_commit_checkout_is_a_pwn_request(tmp_path):
    steps = (
        "      - uses: actions/checkout@v4\n        with:\n"
        "          ref: ${{ github.event.pull_request.merge_commit_sha }}\n"
        "      - run: make\n"
    )
    report = scan_tree(tmp_path, _job(steps))
    assert "pwn-request" in kinds(report)
    assert report.attack_paths


def test_gitlab_commit_title_is_untrusted(tmp_path):
    report = scan_tree(tmp_path, {".gitlab-ci.yml": "t:\n  script:\n    - echo $CI_COMMIT_TITLE\n"})
    assert "variable-injection" in kinds(report)


@pytest.mark.parametrize(
    ("mode", "flagged"), [("", True), ("read", True), ("none", False), ("write-only", False)]
)
def test_cache_mode_that_skips_restores(tmp_path, mode, flagged):
    steps = "      - uses: actions/cache@v5\n      - run: npm publish\n"
    extra = f"    cache-mode: {mode}\n" if mode else ""
    report = scan_tree(tmp_path, _job(steps, extra, on="release"))
    assert ("cache-poisoning" in kinds(report)) is flagged


def test_workflow_level_cache_mode_applies_to_its_jobs(tmp_path):
    tree = _job("      - uses: actions/cache@v5\n      - run: npm publish\n", on="release")
    tree[WF] = "cache-mode: none\n" + tree[WF]
    assert "cache-poisoning" not in kinds(scan_tree(tmp_path, tree))


@pytest.mark.parametrize(
    ("expr", "sources"),
    [
        ("github.event.issue['title']", ["github.event.issue.title"]),
        ("github['event']['issue']['body']", ["github.event.issue.body"]),
        ("format('{0}', github.event.issue['title'])", ["github.event.issue.title"]),
        ("github.event.pull_request['head']['sha']", []),
        ("toJSON(github.event.issue)", ["github.event.issue"]),
        ("toJSON(github.event)", ["github.event"]),
        ("toJson(github)", ["github"]),
        ("contains(toJSON(github.event), 'x')", []),
        ("toJSON(github.event.inputs)", []),
        ("toJSON(github.sha)", []),
        # Without toJSON an object becomes the word "Object".
        ("github.event.issue", []),
    ],
)
def test_bracket_access_and_whole_objects(expr, sources):
    assert github_untrusted_sources(expr) == sources


@pytest.mark.parametrize("expr", ["github.event.issue['title']", "toJSON(github.event.issue)"])
def test_other_spellings_of_injection_are_reported(tmp_path, expr):
    step = f"      - run: echo '${{{{ {expr} }}}}'\n"
    assert "expression-injection" in kinds(scan_tree(tmp_path, _job(step, on="issues")))


ARCHIVE = (
    "      - run: curl -L https://github.com/${{ github.event.pull_request.head.repo.full_name }}"
    "/archive/${{ github.event.pull_request.head.sha }}.tar.gz | tar xz\n"
)
ARCHIVE_ENV = (
    "      - env:\n"
    "          REPO: ${{ github.event.pull_request.head.repo.full_name }}\n"
    "          SHA: ${{ github.event.pull_request.head.sha }}\n"
    "        run: |\n"
    "          curl -L \\\n            https://github.com/$REPO/archive/${SHA}.tar.gz -o a.tgz\n"
    "          tar xf a.tgz\n"
)
GH_API = (
    "      - run: |\n"
    "          gh api repos/o/r/tarball/refs/pull/${{ github.event.number }}/head > a.tgz\n"
    "          tar xf a.tgz\n"
)
GIT_ENV = (
    "      - env: {SHA: '${{ github.event.pull_request.head.sha }}'}\n"
    "        run: git fetch origin $SHA && git checkout $SHA\n"
)


@pytest.mark.parametrize("steps", [ARCHIVE, ARCHIVE_ENV, GH_API, GIT_ENV])
def test_fork_code_without_a_checkout_step_is_a_pwn_request(tmp_path, steps):
    assert "pwn-request" in kinds(scan_tree(tmp_path, _job(steps)))


@pytest.mark.parametrize(
    "steps",
    [
        "      - run: curl -L https://github.com/o/r/archive/v1.tar.gz | tar xz\n",
        "      - run: gh api repos/o/r/pulls/${{ github.event.pull_request.number }} | bash x.sh\n",
        "      - run: curl https://x.example/raw/${{ github.event.pull_request.head.sha }} -o log.txt\n",
    ],
)
def test_other_downloads_are_not_pwn_requests(tmp_path, steps):
    assert "pwn-request" not in kinds(scan_tree(tmp_path, _job(steps)))


def test_gitlab_quotes_do_not_protect_a_line_that_is_parsed_twice(tmp_path):
    def scan(line: str):
        return kinds(scan_tree(tmp_path, {".gitlab-ci.yml": f"a:\n  script:\n    - '{line}'\n"}))

    assert "variable-injection" in scan('eval "echo $CI_COMMIT_TITLE"')
    assert "variable-injection" in scan('bash -c "echo $CI_COMMIT_TITLE"')
    assert "variable-injection" not in scan('echo "$CI_COMMIT_TITLE"')

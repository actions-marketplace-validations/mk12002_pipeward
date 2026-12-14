"""Detection checks added in 0.2.0 — each with a firing case and a clean
counter-example, so a regression in either direction is caught."""

from __future__ import annotations

from conftest import kinds, scan_fixture, scan_tree

from portcullis.core.models import Confidence

CO7 = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"


def wf(on: str, jobs: str, perms: str = "permissions:\n  contents: read\n") -> str:
    return f"on: {on}\n{perms}jobs:\n{jobs}"


def gh(tmp_path, text: str, name: str = "x.yml", **cfg):
    return scan_tree(tmp_path, {f".github/workflows/{name}": text}, **cfg)


def find(report, kind):
    return [f for f in report.findings if f.kind == kind]


# -- R1: pwn-request variants ------------------------------------------------------------


def test_issue_comment_refs_pull_checkout_is_pwn_request(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "issue_comment",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - uses: {CO7}\n        with:\n"
            "          ref: refs/pull/${{ github.event.issue.number }}/merge\n"
            "          persist-credentials: false\n"
            "      - run: make test\n",
        ),
    )
    pwn = find(r, "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.HIGH, (
        "issue_comment is not covered by checkout's guard"
    )


def test_checkout_ref_from_step_output_is_medium_pwn_request(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "issue_comment",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - id: br\n        uses: xt0rted/pull-request-comment-branch@v2\n"
            f"      - uses: {CO7}\n        with:\n"
            "          ref: ${{ steps.br.outputs.head_ref }}\n"
            "          persist-credentials: false\n",
        ),
    )
    pwn = find(r, "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.MEDIUM


def test_manual_gh_pr_checkout_is_pwn_request(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: gh pr checkout ${{ github.event.pull_request.number }}\n",
        ),
    )
    pwn = find(r, "pwn-request")
    assert pwn and "bypasses" in pwn[0].message


def test_protected_checkout_version_lowers_confidence(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - uses: {CO7}\n        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            "          persist-credentials: false\n",
        ),
    )
    pwn = find(r, "pwn-request")[0]
    assert pwn.confidence == Confidence.MEDIUM and "fork-checkout protection" in pwn.message


def test_unprotected_sha_pin_keeps_high_confidence(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1\n"
            "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
            "          persist-credentials: false\n",
        ),
    )
    pwn = find(r, "pwn-request")[0]
    assert pwn.confidence == Confidence.HIGH and "predates" in pwn.message


def test_unsafe_checkout_opt_in(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - uses: {CO7}\n        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            "          allow-unsafe-pr-checkout: true\n          persist-credentials: false\n",
        ),
    )
    assert "unsafe-checkout-opt-in" in kinds(r)
    assert find(r, "pwn-request")[0].confidence == Confidence.HIGH


def test_guarded_pwn_request_is_not_escalated(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    if: github.event.pull_request.head.repo.full_name == github.repository\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1\n"
            "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
            "          persist-credentials: false\n",
        ),
    )
    pwn = find(r, "pwn-request")[0]
    assert pwn.confidence == Confidence.MEDIUM and not pwn.untrusted_reachable
    assert "guarded" in pwn.message


def test_event_filtered_job_gets_no_pwn_or_escalation(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "[push, pull_request_target]",
            "  t:\n    if: github.event_name == 'push'\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - uses: {CO7}\n        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            "          persist-credentials: false\n"
            '      - run: echo "${{ github.event.head_commit.message }}"\n',
        ),
    )
    assert "pwn-request" not in kinds(r)
    inj = find(r, "expression-injection")[0]
    assert not inj.untrusted_reachable and not inj.escalated


def test_dangerous_trigger_mentions_event_policy(tmp_path):
    r = gh(
        tmp_path,
        wf("pull_request_target", "  t:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n"),
    )
    assert "event policy" in find(r, "dangerous-trigger")[0].message


# -- R2: indirect & input injection --------------------------------------------------------


def test_indirect_injection_via_github_output(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - id: meta\n        env:\n"
            "          TITLE: ${{ github.event.pull_request.title }}\n"
            '        run: echo "title=$TITLE" >> "$GITHUB_OUTPUT"\n'
            "      - run: echo ${{ steps.meta.outputs.title }}\n",
        ),
    )
    hit = find(r, "indirect-injection")
    assert hit and "steps.meta.outputs.title" in hit[0].evidence
    assert "expression-injection" not in kinds(r), "env-routed write is safe; only the read is"


def test_indirect_injection_via_github_env(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - env:\n          BR: ${{ github.head_ref }}\n"
            '        run: echo "BRANCH=$BR" >> $GITHUB_ENV\n'
            "      - run: echo ${{ env.BRANCH }}\n",
        ),
    )
    assert find(r, "indirect-injection")


def test_indirect_injection_via_job_outputs_and_needs(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  a:\n    runs-on: ubuntu-latest\n    outputs:\n"
            "      t: ${{ steps.s.outputs.t }}\n    steps:\n"
            "      - id: s\n        env:\n          T: ${{ github.event.pull_request.title }}\n"
            '        run: echo "t=$T" >> "$GITHUB_OUTPUT"\n'
            "  b:\n    needs: a\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo ${{ needs.a.outputs.t }}\n",
        ),
    )
    hits = find(r, "indirect-injection")
    assert hits and hits[0].job_name == "b"


def test_tainted_action_outputs(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - id: files\n        uses: tj-actions/changed-files@0000000000000000000000000000000000000000\n"
            "      - run: echo ${{ steps.files.outputs.all_changed_files }}\n",
        ),
    )
    hit = find(r, "indirect-injection")[0]
    assert hit.confidence == Confidence.MEDIUM and "changed-files" in hit.message


def test_clean_output_usage_not_flagged(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            '      - id: v\n        run: echo "sha=${{ github.sha }}" >> "$GITHUB_OUTPUT"\n'
            "      - run: echo ${{ steps.v.outputs.sha }}\n",
        ),
    )
    assert "indirect-injection" not in kinds(r)


def test_cross_file_reusable_and_composite(tmp_path):
    report = scan_fixture("chain")
    by_file = {(f.file_path, f.kind) for f in report.findings}
    assert (".github/workflows/reusable-label.yml", "indirect-injection") in by_file
    assert (".github/actions/notify/action.yml", "indirect-injection") in by_file
    assert (".github/workflows/reusable-label.yml", "oidc-untrusted") in by_file
    # callee is linked, and no duplicate dangerous-trigger is reported on it
    assert (".github/workflows/reusable-label.yml", "dangerous-trigger") not in by_file
    assert any("linked" in s["reason"] for s in report.skipped)


def test_uncalled_composite_input_is_low_confidence(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            "action.yml": (
                "name: a\ninputs:\n  msg: {}\nruns:\n  using: composite\n  steps:\n"
                "    - run: echo ${{ inputs.msg }}\n      shell: bash\n"
            )
        },
    )
    hit = find(r, "input-injection")[0]
    assert hit.confidence == Confidence.LOW and hit.priority.name == "P3"


def test_azure_macro_injection():
    r = scan_fixture("azure")
    macro = find(r, "macro-injection")
    assert {f.confidence for f in macro} == {Confidence.HIGH, Confidence.MEDIUM}
    assert all("$" in f.remediation for f in macro)


# -- R3: external configuration -------------------------------------------------------------


def test_gitlab_include_findings(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            ".gitlab-ci.yml": (
                "include:\n  - remote: http://example.com/a.yml\n  - project: g/p\n"
                "  - project: g/q\n    ref: 0123456789abcdef0123456789abcdef01234567\n"
                "  - component: example.com/g/c/x@~latest\n  - component: example.com/g/c/y@2.0.1\n"
                "  - template: Security/SAST.gitlab-ci.yml\njob:\n  script: [echo hi]\n"
            )
        },
    )
    remote = find(r, "include-remote")
    assert len(remote) == 1 and "plaintext HTTP" in remote[0].message
    unpinned = find(r, "include-unpinned")
    assert sorted(f.line for f in unpinned) == [3, 6]


def test_jenkins_unpinned_library(tmp_path):
    r = scan_tree(
        tmp_path,
        {
            "Jenkinsfile": (
                "@Library('lib') _\n@Library('lib2@v2.1.0') _\n"
                "pipeline {\n  agent any\n  stages { stage('a') { steps { sh 'echo hi' } } }\n}\n"
            )
        },
    )
    libs = find(r, "unpinned-library")
    assert len(libs) == 1 and libs[0].confidence == Confidence.MEDIUM


def test_azure_repository_resource():
    assert find(scan_fixture("azure"), "unpinned-repository-resource")


# -- R4 ------------------------------------------------------------------------------------


def test_oidc_untrusted(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "issue_comment",
            "  t:\n    runs-on: ubuntu-latest\n    permissions:\n      id-token: write\n"
            "    steps: [{run: echo}]\n",
        ),
    )
    assert find(r, "oidc-untrusted")


def test_oidc_on_trusted_trigger_is_fine(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "push",
            "  t:\n    runs-on: ubuntu-latest\n    permissions:\n      id-token: write\n"
            "    steps: [{run: echo}]\n",
        ),
    )
    assert "oidc-untrusted" not in kinds(r)


def test_reusable_workflow_without_permissions_is_not_missing_permissions(tmp_path):
    r = gh(
        tmp_path,
        "on:\n  workflow_call:\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n",
    )
    assert "missing-permissions" not in kinds(r)


# -- R5 ------------------------------------------------------------------------------------


def test_secrets_context_checks(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "push",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - env:\n          ALL: ${{ toJSON(secrets) }}\n"
            "          PW: ${{ fromJSON(secrets.CREDS).password }}\n        run: ./deploy\n",
        ),
    )
    assert {"overprovisioned-secrets", "unredacted-secrets"} <= kinds(r)


def test_debug_logging(tmp_path):
    r = scan_tree(
        tmp_path,
        {".gitlab-ci.yml": "variables:\n  CI_DEBUG_TRACE: 'true'\njob:\n  script: [echo hi]\n"},
    )
    dbg = find(r, "debug-logging")
    assert dbg and dbg[0].line == 1
    clean = scan_tree(
        tmp_path / "c",
        {".gitlab-ci.yml": "variables:\n  CI_DEBUG_TRACE: 'false'\njob:\n  script: [echo hi]\n"},
    )
    assert "debug-logging" not in kinds(clean)


# -- R6 ------------------------------------------------------------------------------------


def test_cache_poisoning_in_publish_job(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "push",
            "  pub:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/setup-node@0000000000000000000000000000000000000000\n"
            "        with:\n          cache: npm\n      - run: npm publish\n",
        ),
    )
    assert find(r, "cache-poisoning")


def test_no_cache_poisoning_without_cache_or_publish(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "push",
            "  pub:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/setup-node@0000000000000000000000000000000000000000\n"
            "      - run: npm publish\n"
            "  build:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/cache@0000000000000000000000000000000000000000\n"
            "        with:\n          path: x\n          key: k\n      - run: make\n",
        ),
    )
    assert "cache-poisoning" not in kinds(r)


# -- R7 ------------------------------------------------------------------------------------


def test_unsound_condition_block_scalar_disables_guard(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    if: |\n      ${{ github.event.pull_request.head.repo.fork == false }}\n"
            "    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n",
        ),
    )
    f = find(r, "unsound-condition")[0]
    assert f.base_severity.name == "HIGH" and f.untrusted_reachable


def test_unsound_condition_multiple_wrappers_on_step(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "push",
            "  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - if: ${{ success() }} && ${{ false }}\n        run: echo\n",
        ),
    )
    f = find(r, "unsound-condition")[0]
    assert f.base_severity.name == "MEDIUM" and f.step_name


def test_spoofable_bot_check(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    if: github.actor == 'dependabot[bot]'\n    runs-on: ubuntu-latest\n"
            "    steps: [{run: echo}]\n",
        ),
    )
    assert find(r, "spoofable-bot-check")
    safe = gh(
        tmp_path / "s",
        wf(
            "pull_request_target",
            "  t:\n    if: github.event.pull_request.user.login == 'dependabot[bot]'\n"
            "    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n",
        ),
    )
    assert "spoofable-bot-check" not in kinds(safe)


def test_unsound_contains(tmp_path):
    r = gh(
        tmp_path,
        wf(
            "pull_request_target",
            "  t:\n    if: contains('main release', github.head_ref)\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - if: contains('a b', github.ref)\n        run: echo\n"
            "      - if: contains(fromJSON('[\"a\"]'), github.ref)\n        run: echo\n",
        ),
    )
    found = find(r, "unsound-contains")
    assert sorted(f.base_severity.name for f in found) == ["LOW", "MEDIUM"]

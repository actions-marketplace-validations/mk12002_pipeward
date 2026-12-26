"""False-positive classes found by hand-reviewing Pipeward's highest-confidence
results on ~940 popular public repositories. Each test reproduces the shape
with inert content, plus the nearby shape that must still be flagged."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import FIXED_NOW, write_tree

from pipeward.core.engine import scan
from pipeward.core.models import Confidence, ScanConfig
from pipeward.core.taint import github_untrusted_sources
from pipeward.platforms.github_actions import condition_guard

W = ".github/workflows/w.yml"


def _scan(tmp_path: Path, workflow: str, extra: dict[str, str] | None = None):
    write_tree(tmp_path, {W: workflow, **(extra or {})})
    return scan(tmp_path, ScanConfig(platforms={"github"}), now=FIXED_NOW)


def _kinds(result, kind: str):
    return [f for f in result.findings if f.kind == kind]


def _high_paths(result):
    return [p for p in result.attack_paths if p.confidence == Confidence.HIGH]


# -- typed fields are not injectable ------------------------------------------------


def test_typed_leaves_of_untrusted_subtrees_are_not_sources():
    for safe in (
        "github.event.pull_request.head.repo.fork",
        "github.event.pull_request.head.sha",
        "github.event.workflow_run.pull_requests[0].number",
        "github.event.head_commit.id",
        "github.event.pull_request.head.repo.full_name",
        "github.event.workflow_run.head_repository.full_name",
        "github.event.pull_request.head.user.login",
    ):
        assert github_untrusted_sources(safe) == [], safe
    for unsafe in (
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.event.pull_request.head.repo.default_branch",
        "github.event.pull_request.head.repo.description",
        "github.event.head_commit.message",
        "github.event.head_commit.author.name",
        "github.event.workflow_run.pull_requests[0].head.ref",
        "toJSON(github.event.pull_request.head)",
        "format('{0}', github.event.issue.title)",
    ):
        assert github_untrusted_sources(unsafe), unsafe


def test_boolean_fork_flag_in_run_is_not_injection(tmp_path: Path):
    # openobserve-style status gate.
    r = _scan(
        tmp_path,
        "on: pull_request_target\npermissions:\n  statuses: write\njobs:\n  g:\n"
        "    runs-on: ubuntu-latest\n    steps:\n"
        '      - run: if [ "${{ github.event.pull_request.head.repo.fork }}" = true ]; then echo f; fi\n',
    )
    assert not _kinds(r, "expression-injection")


def test_bare_tojson_in_github_script_is_safe_but_quoted_is_not(tmp_path: Path):
    bare = (
        "on:\n  workflow_run:\n    workflows: [ci]\n    types: [completed]\njobs:\n  c:\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/github-script@v8\n"
        "        with:\n          script: |\n"
        "            const prs = ${{ toJSON(github.event.workflow_run.pull_requests) }};\n"
        "            core.info(String(prs.length))\n"
    )
    assert not _kinds(_scan(tmp_path, bare), "script-injection")
    quoted = bare.replace(
        "const prs = ${{ toJSON(github.event.workflow_run.pull_requests) }};",
        "const prs = `${{ toJSON(github.event.workflow_run.pull_requests) }}`;",
    )
    assert _kinds(_scan(tmp_path, quoted), "script-injection")


# -- payloads the event does not carry ----------------------------------------------


def test_pull_request_ref_under_issue_comment_is_the_default_branch(tmp_path: Path):
    # dolt-style: on issue_comment, github.event.pull_request is absent.
    r = _scan(
        tmp_path,
        "on:\n  pull_request:\n  issue_comment:\n    types: [created]\njobs:\n  t:\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n"
        "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: make test\n",
    )
    assert not _kinds(r, "pwn-request")


def test_issue_number_ref_under_issue_comment_is_still_flagged(tmp_path: Path):
    r = _scan(
        tmp_path,
        "on:\n  issue_comment:\n    types: [created]\njobs:\n  t:\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
        "        with:\n          ref: refs/pull/${{ github.event.issue.number }}/head\n"
        "      - run: make test\n",
    )
    assert _kinds(r, "pwn-request")


# -- git fetch without a checkout -------------------------------------------------


FETCH_ONLY = (
    "on: pull_request_target\npermissions:\n  contents: write\njobs:\n  s:\n"
    "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n"
    "      - run: |\n"
    '          git fetch origin "+refs/pull/${{ github.event.pull_request.number }}/head:refs/pr/head"\n'
    "          base=$(git merge-base origin/main refs/pr/head)\n"
    '          node scripts/check.mjs "$base" refs/pr/head\n'
)


def test_fetching_pr_objects_without_checkout_is_not_pwn_request(tmp_path: Path):
    # cursor/plugins and openwork-style screening: objects only.
    assert not _kinds(_scan(tmp_path, FETCH_ONLY), "pwn-request")


def test_fetch_then_checkout_is_pwn_request(tmp_path: Path):
    wf = FETCH_ONLY.replace("node scripts/check.mjs", "git checkout FETCH_HEAD && make #")
    assert _kinds(_scan(tmp_path, wf), "pwn-request")


def test_fetch_then_checkout_in_a_later_step_is_pwn_request(tmp_path: Path):
    wf = FETCH_ONLY + "      - run: git checkout refs/pr/head && make\n"
    assert _kinds(_scan(tmp_path, wf), "pwn-request")


# -- guards ---------------------------------------------------------------------------


def test_guard_inside_or_with_a_trusted_event_branch():
    # opencost-style.
    cond = (
        "${{ (always() && !cancelled()) && ( github.event_name == 'merge_group' || "
        "(github.event_name == 'pull_request_target' && "
        "github.event.pull_request.head.repo.full_name == github.repository)) }}"
    )
    assert condition_guard(cond) == "same-repository (non-fork) check"
    assert (
        condition_guard(
            "github.event_name == 'push' || contains(github.event.pull_request.labels.*.name, 'x')"
        )
        == ""
    )
    assert (
        condition_guard(
            "github.event.pull_request.head.repo.full_name == github.repository || always()"
        )
        == ""
    )


def test_negated_event_branch_is_judged_against_the_real_triggers():
    # BuilderIO-style: the branch that can run on workflow_run is guarded.
    cond = (
        "github.event_name != 'workflow_run' || (github.event.workflow_run.event == 'push' "
        "&& github.event.workflow_run.head_repository.full_name == github.repository)"
    )
    assert condition_guard(cond, {"pull_request", "workflow_run"}, {"workflow_run"})
    # ...but if pull_request_target is also a trigger, the first branch reaches it.
    assert not condition_guard(
        cond, {"pull_request_target", "workflow_run"}, {"pull_request_target", "workflow_run"}
    )


def test_upstream_push_check_guards_workflow_run(tmp_path: Path):
    # airbyte-style: the triggering run came from a push, which forks cannot do.
    r = _scan(
        tmp_path,
        "on:\n  workflow_run:\n    workflows: [Publish]\n    types: [completed]\njobs:\n  n:\n"
        "    if: github.event.workflow_run.event == 'push'\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v6\n        with:\n"
        "          ref: ${{ github.event.workflow_run.head_sha }}\n      - run: make\n",
    )
    pwn = _kinds(r, "pwn-request")
    assert pwn and all(not f.untrusted_reachable for f in pwn)
    assert not _high_paths(r)


def test_guarded_job_attack_path_is_low_confidence(tmp_path: Path):
    # watchdog-style: maintainers only.
    r = _scan(
        tmp_path,
        "on:\n  issue_comment:\n    types: [created]\njobs:\n  c:\n"
        '    if: contains(fromJSON(\'["OWNER", "MEMBER"]\'), github.event.comment.author_association)\n'
        "    runs-on: ubuntu-latest\n    permissions:\n      contents: write\n    steps:\n"
        '      - run: echo "${{ github.event.comment.body }}"\n',
    )
    assert _kinds(r, "expression-injection")
    assert r.attack_paths and all(p.confidence == Confidence.LOW for p in r.attack_paths)
    assert "guarded by" in r.attack_paths[0].entry


# -- access-check gate: a dependent job trusting a permission-lookup output ----------

# A gate job that asks GitHub for the commenter's/author's rights and exports a
# trust-named output; the privileged job runs only when that output is 'true'.
# v4.2.2 predates GitHub's fork-checkout protection, so the checkout is a real sink.
_ACCESS_GATE_STEP = (
    "      - id: check\n"
    "        uses: actions/github-script@v7\n"
    "        with:\n"
    "          script: |\n"
    "            const r = await github.rest.repos.getCollaboratorPermissionLevel("
    "{ ...context.repo, username: context.payload.pull_request.user.login });\n"
    "            core.setOutput('result', ['admin','write'].includes(r.data.permission) "
    "? 'true' : 'false');\n"
)


def _access_gate_workflow(output_name: str, gate_step: str, run_if: str) -> str:
    return (
        "on:\n  pull_request_target:\njobs:\n"
        "  gate:\n    runs-on: ubuntu-latest\n    outputs:\n"
        f"      {output_name}: ${{{{ steps.check.outputs.result }}}}\n"
        "    steps:\n"
        f"{gate_step}"
        "  run:\n    needs: gate\n"
        f"    if: {run_if}\n"
        "    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4.2.2\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: make\n"
    )


def test_access_check_in_gate_guards_dependent_job(tmp_path: Path):
    # radixark/miles-style: the gate resolves the author's permission and the
    # privileged job runs only for write/admin. A real permission check behind a
    # trust-named output resolves the gate, so the path is dropped, not just
    # downgraded (contrast the two negatives below, which stay at MEDIUM).
    r = _scan(
        tmp_path,
        _access_gate_workflow("allowed", _ACCESS_GATE_STEP, "needs.gate.outputs.allowed == 'true'"),
    )
    assert _kinds(r, "pwn-request")
    assert not r.attack_paths


def test_access_check_but_output_name_does_not_mean_trust_still_high(tmp_path: Path):
    # `is_external == 'true'` is the opposite polarity: true means an outsider, so
    # the same permission lookup is often used to make outsiders follow a rule,
    # not to admit them. Neither the trust-name downgrade nor the access-check
    # guard applies, so the path stays HIGH.
    r = _scan(
        tmp_path,
        _access_gate_workflow(
            "is_external", _ACCESS_GATE_STEP, "needs.gate.outputs.is_external == 'true'"
        ),
    )
    assert _high_paths(r)


def test_access_check_only_in_a_comment_is_not_resolved(tmp_path: Path):
    # The gate's step merely mentions the API in a comment; it does not call it.
    # The trust-named output alone downgrades to MEDIUM, but the access-check
    # guard must not fire, so the path is surfaced, not dropped.
    commented = (
        "      - id: check\n"
        "        uses: actions/github-script@v7\n"
        "        with:\n"
        "          script: |\n"
        "            // getCollaboratorPermissionLevel would go here one day\n"
        "            core.setOutput('result', 'true');\n"
    )
    r = _scan(
        tmp_path,
        _access_gate_workflow("allowed", commented, "needs.gate.outputs.allowed == 'true'"),
    )
    assert r.attack_paths and not _high_paths(r)


def test_access_check_in_a_different_step_than_the_output_is_not_resolved(tmp_path: Path):
    # The output comes from step `set`, while the permission lookup lives in an
    # unrelated step `other`. The output is not backed by the check, so the
    # access-check guard must not fire and the path is surfaced, not dropped.
    two_steps = (
        "      - id: other\n"
        "        uses: actions/github-script@v7\n"
        "        with:\n"
        "          script: |\n"
        "            await github.rest.repos.getCollaboratorPermissionLevel("
        "{ ...context.repo, username: 'x' });\n"
        "      - id: set\n"
        '        run: echo "result=true" >> "$GITHUB_OUTPUT"\n'
    )
    workflow = (
        "on:\n  pull_request_target:\njobs:\n"
        "  gate:\n    runs-on: ubuntu-latest\n    outputs:\n"
        "      allowed: ${{ steps.set.outputs.result }}\n"
        "    steps:\n"
        f"{two_steps}"
        "  run:\n    needs: gate\n    if: needs.gate.outputs.allowed == 'true'\n"
        "    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4.2.2\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n      - run: make\n"
    )
    r = _scan(tmp_path, workflow)
    assert r.attack_paths and not _high_paths(r)


# -- approval gates -----------------------------------------------------------------


LABEL_GATED = (
    "on:\n  pull_request_target:\n    types: [labeled]\njobs:\n  it:\n"
    "    if: github.event.label.name == 'ok-to-test'\n    runs-on: ubuntu-latest\n"
    # v4.2.2 predates GitHub's fork-checkout protection.
    "    steps:\n      - uses: actions/checkout@v4.2.2\n        with:\n"
    "          ref: ${{ github.event.pull_request.head.sha }}\n"
    "      - run: make test\n        env:\n          TOKEN: ${{ secrets.CLOUD_KEY }}\n"
)


def test_label_gate_lowers_pwn_request_confidence(tmp_path: Path):
    # feast-style.
    r = _scan(tmp_path, LABEL_GATED)
    pwn = _kinds(r, "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.MEDIUM
    assert "label gate" in pwn[0].message
    assert pwn[0].untrusted_reachable  # still reachable: TOCTOU after labeling
    assert not _high_paths(r)


def test_environment_gate_propagates_through_needs(tmp_path: Path):
    # cilium-style: the first job is environment-gated; later jobs need it.
    r = _scan(
        tmp_path,
        "on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        "    environment: images\n    steps:\n      - run: echo build\n"
        "  use:\n    needs: build\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: make\n        env:\n          K: ${{ secrets.K }}\n",
    )
    pwn = _kinds(r, "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.MEDIUM
    assert "environment 'images'" in pwn[0].message


def test_ungated_pwn_request_stays_high(tmp_path: Path):
    wf = LABEL_GATED.replace("    if: github.event.label.name == 'ok-to-test'\n", "")
    pwn = _kinds(_scan(tmp_path, wf), "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.HIGH


# -- checkout into a subdirectory that is only read ---------------------------------


SUBDIR = (
    "on: pull_request_target\njobs:\n  lic:\n    runs-on: ubuntu-latest\n    steps:\n"
    "      - uses: actions/checkout@v6\n"
    "      - uses: actions/checkout@v4.2.2\n        with:\n"
    "          ref: ${{ github.event.pull_request.head.sha }}\n          path: prtree\n"
    "      - run: ./scripts/verify.sh\n        env:\n          K: ${{ secrets.K }}\n"
)


def test_unreferenced_subdirectory_checkout_is_medium(tmp_path: Path):
    pwn = _kinds(_scan(tmp_path, SUBDIR), "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.MEDIUM
    assert "subdirectory 'prtree'" in pwn[0].message


def test_subdirectory_used_by_a_later_step_stays_high(tmp_path: Path):
    wf = SUBDIR.replace("./scripts/verify.sh", "cd prtree && make")
    pwn = _kinds(_scan(tmp_path, wf), "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.HIGH
    wf = SUBDIR.replace(
        "      - run: ./scripts/verify.sh\n",
        "      - run: make\n        working-directory: prtree\n",
    )
    pwn = _kinds(_scan(tmp_path, wf), "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.HIGH


# -- second hunt (9,000+ repositories) ------------------------------------------------


def test_required_output_of_guarded_job_propagates_under_always(tmp_path: Path):
    # onyx-style: the privileged job uses always() but needs a guarded job's output.
    r = _scan(
        tmp_path,
        "on:\n  workflow_run:\n    workflows: [ci]\n    types: [completed]\njobs:\n"
        "  find:\n    if: github.event.workflow_run.head_repository.full_name == github.repository\n"
        "    runs-on: ubuntu-latest\n    outputs:\n      pr: ${{ steps.p.outputs.n }}\n"
        "    steps:\n      - id: p\n        run: echo n=1 >> $GITHUB_OUTPUT\n"
        "  publish:\n    needs: [find]\n    if: always() && needs.find.outputs.pr != ''\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.2.2\n"
        "        with:\n          ref: ${{ github.event.workflow_run.head_sha }}\n"
        "      - run: make\n        env:\n          K: ${{ secrets.K }}\n",
    )
    pwn = _kinds(r, "pwn-request")
    assert pwn and all(not f.untrusted_reachable for f in pwn)
    assert not _high_paths(r)


def test_always_without_required_output_does_not_inherit_guard(tmp_path: Path):
    r = _scan(
        tmp_path,
        "on: pull_request_target\njobs:\n"
        "  find:\n    if: github.event.pull_request.head.repo.full_name == github.repository\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        "  use:\n    needs: [find]\n    if: always()\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4.2.2\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: make\n        env:\n          K: ${{ secrets.K }}\n",
    )
    pwn = _kinds(r, "pwn-request")
    assert pwn and pwn[0].untrusted_reachable and pwn[0].confidence == Confidence.HIGH


def test_computed_trust_output_is_an_approval_gate(tmp_path: Path):
    # cal.diy-style: a script decides trust; later jobs need its output.
    r = _scan(
        tmp_path,
        "on: pull_request_target\njobs:\n"
        "  trust-check:\n    runs-on: ubuntu-latest\n    outputs:\n"
        "      is-trusted: ${{ steps.c.outputs.t }}\n    steps:\n"
        "      - id: c\n        run: echo t=false >> $GITHUB_OUTPUT\n"
        "  build:\n    needs: [trust-check]\n"
        "    if: needs.trust-check.outputs.is-trusted == 'true'\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4.2.2\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: make\n        env:\n          K: ${{ secrets.K }}\n",
    )
    pwn = _kinds(r, "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.MEDIUM
    assert "computed trust check" in pwn[0].message


def test_label_gate_with_a_trusted_event_branch(tmp_path: Path):
    # poetry-style: (pull_request && same-repo) || (pull_request_target && label).
    r = _scan(
        tmp_path,
        "on:\n  pull_request:\n  pull_request_target:\n    types: [labeled, synchronize]\njobs:\n"
        "  deploy:\n    if: >\n"
        "      (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)\n"
        "      || (github.event_name == 'pull_request_target' && contains(github.event.pull_request.labels.*.name, 'docs'))\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.2.2\n"
        "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: make\n        env:\n          K: ${{ secrets.K }}\n",
    )
    pwn = _kinds(r, "pwn-request")
    assert pwn and pwn[0].confidence == Confidence.MEDIUM and "label gate" in pwn[0].message


def test_constant_false_condition_makes_job_unreachable(tmp_path: Path):
    # continue-style: a disabled job (`if: false`) never runs.
    for cond in ("false", "${{ false }}", "${{ false && github.event.action == 'opened' }}"):
        r = _scan(
            tmp_path,
            "on: issues\njobs:\n  j:\n    if: " + cond + "\n    runs-on: ubuntu-latest\n"
            "    permissions:\n      issues: write\n    steps:\n"
            '      - run: echo "${{ github.event.issue.title }}"\n',
        )
        inj = _kinds(r, "expression-injection")
        # A disabled job is unreachable: no reachable finding, no attack path.
        assert all(not f.untrusted_reachable for f in inj), cond
        assert not r.attack_paths, cond
    # ...but a real condition still fires.
    r = _scan(
        tmp_path,
        "on: issues\njobs:\n  j:\n    if: github.event.action == 'opened'\n"
        "    runs-on: ubuntu-latest\n    permissions:\n      issues: write\n    steps:\n"
        '      - run: echo "${{ github.event.issue.title }}"\n',
    )
    assert any(f.untrusted_reachable for f in _kinds(r, "expression-injection"))


def test_interpolation_into_quoted_heredoc_is_inert(tmp_path: Path):
    # harvester-style: a quoted heredoc body is not parsed by the shell.
    quoted = (
        "on: issues\njobs:\n  j:\n    runs-on: ubuntu-latest\n    permissions:\n"
        "      issues: write\n    steps:\n      - run: |\n"
        "          TITLE=$(cat <<'EOF'\n"
        "          ${{ github.event.issue.title }}\n"
        "          EOF\n"
        "          )\n"
        "          echo done\n"
    )
    assert not _kinds(_scan(tmp_path, quoted), "expression-injection")
    # An UNQUOTED heredoc still expands, so it is still flagged.
    unquoted = quoted.replace("<<'EOF'", "<<EOF")
    assert _kinds(_scan(tmp_path, unquoted), "expression-injection")


def test_untrusted_field_in_a_comparison_or_ternary_is_inert(tmp_path: Path):
    # varlock-style: the value is always one of two literals.
    r = _scan(
        tmp_path,
        "on: pull_request\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: bun run audit:${{ github.head_ref == 'release' && 'critical' || 'pr' }}\n",
    )
    assert not _kinds(r, "expression-injection")
    # contains()/comparison guards are boolean, not attacker text.
    r = _scan(
        tmp_path,
        "on: issues\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: echo ${{ contains(github.event.issue.title, 'bug') }}\n",
    )
    assert not _kinds(r, "expression-injection")
    # ...but format() produces attacker text and is still flagged.
    r = _scan(
        tmp_path,
        "on: issues\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: echo ${{ format('t={0}', github.event.issue.title) }}\n",
    )
    assert _kinds(r, "expression-injection")


def test_workflow_run_from_push_only_upstream_is_not_outsider_reachable(tmp_path: Path):
    # automq/fleetbase-style: a release workflow_run whose upstream runs on tags.
    write_tree(
        tmp_path,
        {
            ".github/workflows/release.yml": "name: GitHub Release\non:\n  push:\n    tags: ['*']\n"
            "jobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo release\n",
            ".github/workflows/docker.yml": "name: Docker\non:\n  workflow_run:\n"
            "    workflows: [GitHub Release]\n    types: [completed]\njobs:\n  pub:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            '      - run: TAG="${{ github.event.workflow_run.head_branch }}"\n'
            "        env:\n          K: ${{ secrets.K }}\n",
        },
    )
    r = scan(tmp_path, ScanConfig(platforms={"github"}), now=FIXED_NOW)
    inj = [f for f in r.findings if f.kind == "expression-injection"]
    assert all(not f.untrusted_reachable for f in inj)
    assert not _high_paths(r)


def test_workflow_run_from_pull_request_upstream_stays_reachable(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            ".github/workflows/ci.yml": "name: CI\non:\n  pull_request:\njobs:\n  b:\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ci\n",
            ".github/workflows/docker.yml": "name: Docker\non:\n  workflow_run:\n"
            "    workflows: [CI]\n    types: [completed]\njobs:\n  pub:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            '      - run: TAG="${{ github.event.workflow_run.head_branch }}"\n'
            "        env:\n          K: ${{ secrets.K }}\n",
        },
    )
    r = scan(tmp_path, ScanConfig(platforms={"github"}), now=FIXED_NOW)
    assert any(f.untrusted_reachable for f in r.findings if f.kind == "expression-injection")


def test_repo_url_fields_are_not_injectable(tmp_path: Path):
    # lvgl-style: clone_url is built from name-constrained owner/repo.
    r = _scan(
        tmp_path,
        "on: pull_request\njobs:\n  j:\n    runs-on: [self-hosted]\n    steps:\n"
        '      - run: REPO_URL="${{ github.event.pull_request.head.repo.clone_url }}"\n',
    )
    assert not _kinds(r, "expression-injection")


# -- workflow_run / push payload subtleties (found re-verifying the wider hunt) -----


def test_workflow_run_head_branch_pinned_by_exact_branches_is_not_reachable(tmp_path: Path):
    # deviantony/docker-elk-style: the workflow_run is restricted to an exact
    # branches list, so head_branch can only be one of those constants and
    # cannot carry a payload.
    pinned = (
        "on:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\n"
        "    branches: [update/main, update/tls]\n"
        "jobs:\n  m:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/github-script@v7\n        with:\n          script: |\n"
        "            await del('heads/${{ github.event.workflow_run.head_branch }}')\n"
    )
    r = _scan(tmp_path, pinned)
    inj = _kinds(r, "script-injection")
    assert inj and all(not f.untrusted_reachable for f in inj)
    assert not _high_paths(r)
    # A glob branches filter does not pin the value → still reachable.
    globbed = pinned.replace("[update/main, update/tls]", "['update/*']")
    assert any(f.untrusted_reachable for f in _kinds(_scan(tmp_path, globbed), "script-injection"))


def test_workflow_run_pull_requests_is_not_outsider_reachable(tmp_path: Path):
    # Provenance-Emu-style: github.event.workflow_run.pull_requests is empty for
    # fork PRs (populated only for same-repo PRs, which need write access).
    r = _scan(
        tmp_path,
        "on:\n  workflow_run:\n    workflows: [Build]\n    types: [completed]\n"
        "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: N=$(echo '${{ toJSON(github.event.workflow_run.pull_requests) }}' | jq '.[0]')\n",
    )
    inj = _kinds(r, "expression-injection")
    assert inj and all(not f.untrusted_reachable for f in inj)
    assert not _high_paths(r)


def test_push_commit_message_not_reachable_via_other_untrusted_triggers(tmp_path: Path):
    # Rikorose/DeepFilterNet-style: head_commit exists only on push (write
    # access); the pull_request and workflow_run triggers that make the job
    # "untrusted" do not carry that payload.
    r = _scan(
        tmp_path,
        "on:\n  push:\n    branches: [main]\n  pull_request:\n  workflow_run:\n"
        "    workflows: [publish]\n    types: [completed]\n"
        "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        '      - run: echo "tag ${{ github.event.head_commit.message }}"\n',
    )
    inj = _kinds(r, "expression-injection")
    assert inj and all(not f.untrusted_reachable for f in inj)
    assert not _high_paths(r)


def test_review_events_from_forks_get_no_secrets_or_write_token(tmp_path: Path):
    # GitHub gives fork PRs a read-only token and no secrets on the review
    # events, exactly as on pull_request, even under `permissions: write`.
    wf = (
        "on: EVENT\npermissions:\n  contents: write\njobs:\n  j:\n"
        "    runs-on: ubuntu-latest\n    steps:\n"
        '      - run: echo "${{ SOURCE }}"\n'
        "        env:\n          K: ${{ secrets.K }}\n"
    )
    for event in ("pull_request_review", "pull_request_review_comment"):
        src = wf.replace("EVENT", event).replace("SOURCE", "github.event.pull_request.head.ref")
        r = _scan(tmp_path, src)
        assert _kinds(r, "expression-injection"), event  # still reported
        assert not r.attack_paths, event
        # A self-hosted runner is still within an outsider's reach.
        hosted = _scan(tmp_path, src.replace("ubuntu-latest", "[self-hosted]"))
        assert [p.title.split(" -> ")[-1].split(" → ")[-1] for p in hosted.attack_paths] == [
            "runner"
        ], event
    # issue_comment does run with secrets: it must stay a HIGH path.
    r = _scan(
        tmp_path,
        wf.replace("EVENT", "issue_comment").replace("SOURCE", "github.event.comment.body"),
    )
    assert _high_paths(r)


@pytest.mark.parametrize(
    ("event", "expr"),
    [
        ("issues", "join(github.event.issue.labels.*.name, ',')"),
        ("pull_request_target", "toJSON(github.event.pull_request.labels)"),
        ("issues", "github.event.label.name"),
    ],
)
def test_label_names_are_reported_but_not_as_reachable_by_outsiders(tmp_path: Path, event, expr):
    text = (
        f"on: {event}\npermissions: {{}}\njobs:\n  a:\n    runs-on: ubuntu-24.04\n"
        f'    steps:\n      - run: echo "${{{{ {expr} }}}}"\n'
    )
    report = scan(write_tree(tmp_path, {".github/workflows/a.yml": text}))
    (hit,) = [f for f in report.findings if f.kind == "expression-injection"]
    assert not hit.untrusted_reachable
    assert hit.priority.name != "P0"

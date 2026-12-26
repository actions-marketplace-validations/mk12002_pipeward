"""R8: AI agents in workflows. Way in, who can start it, and what is done with its output.

Every vulnerable shape has a safe twin. The shapes come from real workflows,
among them the issue triage job through which Cline was attacked in 2026."""

from __future__ import annotations

import pytest
from conftest import scan_tree

from pipeward.core.agents import agent_of
from pipeward.core.models import Confidence, Priority, Report, Severity, Step, UsesRef

WF = ".github/workflows/agent.yml"
SHA = "a" * 40


def _wf(steps: str, *, on: str = "issues:\n    types: [opened]", job: str = "") -> str:
    indented = "".join(f"      {ln}\n" if ln else "\n" for ln in steps.strip("\n").splitlines())
    return (
        f"on:\n  {on}\npermissions: {{}}\njobs:\n  triage:\n    runs-on: ubuntu-latest\n"
        f"{job}    permissions:\n      issues: write\n    steps:\n{indented}"
    )


def _scan(tmp_path, text: str, **more: str) -> Report:
    files = {WF: text}
    files.update({f".github/workflows/{k}.yml": v for k, v in more.items()})
    return scan_tree(tmp_path, files)


def _r8(report: Report) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in report.findings:
        if f.rule_id == "R8":
            out.setdefault(f.kind, []).append(f)
    return out


CLAUDE_OPEN = f"""
- uses: anthropics/claude-code-action@{SHA}
  id: ai
  with:
    anthropic_api_key: ${{{{ secrets.ANTHROPIC_API_KEY }}}}
    allowed_non_write_users: "*"
    claude_args: --allowedTools "Bash,Read"
    prompt: |
      Triage this issue: ${{{{ github.event.issue.body }}}}
"""


# -- the way in ---------------------------------------------------------------------


def test_strangers_issue_reaches_a_powerful_agent_and_the_secrets(tmp_path):
    report = _scan(tmp_path, _wf(CLAUDE_OPEN))
    found = _r8(report)
    (prompt,) = found["agent-prompt-injection"]
    assert prompt.priority is Priority.P0
    assert "github.event.issue.body" in prompt.message
    assert prompt.confidence is Confidence.HIGH
    (opened,) = found["agent-open-trigger"]
    assert "allowed_non_write_users: '*'" in opened.message
    (path,) = report.attack_paths
    assert path.title == "agent-prompt-injection in 'triage' -> secrets, write-token"
    assert path.severity is Severity.CRITICAL
    # `issues: write` cannot push code, so the path must not say it can.
    assert path.impact == [
        "exfiltrate the listed secrets",
        "change the repository's issues with the job token",
    ]


def test_agent_with_a_short_tool_list_ranks_lower_and_reaches_no_secrets(tmp_path):
    text = CLAUDE_OPEN.replace("Bash,Read", "Bash(gh issue edit:*),Read")
    report = _scan(tmp_path, _wf(text))
    found = _r8(report)
    assert set(found) == {"agent-prompt-injection"}
    assert found["agent-prompt-injection"][0].priority is Priority.P1
    (path,) = report.attack_paths
    assert path.title.endswith("-> write-token")
    assert path.severity is Severity.HIGH


def test_actions_own_access_check_keeps_strangers_out(tmp_path):
    text = CLAUDE_OPEN.replace('    allowed_non_write_users: "*"\n', "")
    report = _scan(tmp_path, _wf(text))
    (f,) = _r8(report)["agent-prompt-injection"]
    assert f.priority is Priority.P3
    assert "refuses to start for people without write access" in f.message
    assert not report.attack_paths


def test_documented_mention_setup_is_silent(tmp_path):
    text = _wf(
        f"""
- uses: anthropics/claude-code-action@{SHA}
  with:
    anthropic_api_key: ${{{{ secrets.ANTHROPIC_API_KEY }}}}
""",
        on="issue_comment:\n    types: [created]",
        job="    if: contains(github.event.comment.body, '@claude')\n",
    )
    assert not _r8(_scan(tmp_path, text))


def test_mention_setup_opened_to_everyone_is_reported(tmp_path):
    text = _wf(
        f"""
- uses: anthropics/claude-code-action@{SHA}
  with:
    anthropic_api_key: ${{{{ secrets.ANTHROPIC_API_KEY }}}}
    allowed_non_write_users: "*"
""",
        on="issue_comment:\n    types: [created]",
    )
    (f,) = _r8(_scan(tmp_path, text))["agent-prompt-injection"]
    assert "read automatically" in f.message


@pytest.mark.parametrize(
    "guard",
    [
        "    if: github.event.issue.author_association == 'OWNER'\n",
        '    if: contains(fromJSON(\'["OWNER","MEMBER"]\'), github.event.issue.author_association)\n',
    ],
)
def test_author_check_on_the_job_keeps_strangers_out(tmp_path, guard):
    report = _scan(tmp_path, _wf(CLAUDE_OPEN, job=guard))
    found = _r8(report)
    assert "agent-open-trigger" not in found
    assert all(f.priority is Priority.P3 for f in found["agent-prompt-injection"])


@pytest.mark.parametrize(
    "on",
    ["push:\n    branches: [main]", "workflow_dispatch:", "schedule:\n    - cron: '0 0 * * *'"],
)
def test_trusted_triggers_are_silent(tmp_path, on):
    text = CLAUDE_OPEN.replace("${{ github.event.issue.body }}", "the open issues")
    assert not _r8(_scan(tmp_path, _wf(text, on=on)))


def test_fork_pull_request_gets_no_secrets_so_it_is_not_p0(tmp_path):
    text = CLAUDE_OPEN.replace("github.event.issue.body", "github.event.pull_request.body")
    report = _scan(tmp_path, _wf(text, on="pull_request:"))
    assert all(f.priority >= Priority.P2 for fs in _r8(report).values() for f in fs)


def test_text_handed_over_in_the_environment(tmp_path):
    text = _wf(f"""
- uses: google-github-actions/run-gemini-cli@{SHA}
  env:
    ISSUE_TITLE: ${{{{ github.event.issue.title }}}}
  with:
    prompt: Look at the variable ISSUE_TITLE and pick a label.
""")
    found = _r8(_scan(tmp_path, text))
    assert "$ISSUE_TITLE" in found["agent-prompt-injection"][0].message
    # Without a list of core tools this action approves everything, the shell included.
    assert "approves every tool" in found["agent-open-trigger"][0].message


@pytest.mark.parametrize("key", ['"coreTools": ["run_shell_command(gh label list)"]', '"core": []'])
def test_gemini_core_tools_limit_it(tmp_path, key):
    text = _wf(f"""
- uses: google-github-actions/run-gemini-cli@{SHA}
  with:
    settings: '{{{key}}}'
    prompt: ${{{{ github.event.issue.title }}}}
""")
    assert set(_r8(_scan(tmp_path, text))) == {"agent-prompt-injection"}


def test_qwen_approval_mode_turns_the_blanket_approval_off(tmp_path):
    text = f"""
- uses: QwenLM/qwen-code-action@{SHA}
  with:
    prompt: ${{{{ github.event.issue.title }}}}
"""
    assert "agent-open-trigger" in _r8(_scan(tmp_path / "a", _wf(text)))
    limited = text + "    approval_mode: default\n"
    assert "agent-open-trigger" not in _r8(_scan(tmp_path / "b", _wf(limited)))


@pytest.mark.parametrize(
    "prompt",
    [
        "Run gh issue view and answer it.",
        "/dedupe ${{ github.repository }}/issues/${{ github.event.issue.number }}",
    ],
)
def test_agent_told_to_read_the_issue_itself(tmp_path, prompt):
    text = _wf(f"""
- uses: anthropics/claude-code-action/base-action@{SHA}
  with:
    prompt: "{prompt}"
    claude_args: --allowedTools "Bash(gh issue view:*)"
""")
    (f,) = _r8(_scan(tmp_path, text))["agent-prompt-injection"]
    assert f.priority is Priority.P2  # no secret in this job, and one allowed command
    assert "the issue or pull request" in f.message


@pytest.mark.parametrize(
    "save",
    [
        'gh issue view "$N" --json body > current.json',
        "jq '.issue | {title, body}' \"$GITHUB_EVENT_PATH\" > current.json",
        'OUT=current.json\ngh issue view "$N" \\\n  --json title,body \\\n  | jq . > "$OUT"',
    ],
)
def test_issue_saved_to_a_file_the_prompt_names(tmp_path, save):
    body = "\n".join("    " + ln for ln in save.splitlines())
    text = _wf(f"""
- run: |
{body}
- uses: openai/codex-action@{SHA}
  with:
    allow-users: "*"
    sandbox: workspace-write
    prompt: Read `current.json` and find duplicates.
""")
    (f,) = _r8(_scan(tmp_path, text))["agent-prompt-injection"]
    assert "saved with" in f.message
    assert "current.json" in f.message
    # A read-only sandbox can only answer wrongly.
    calm = text.replace("workspace-write", "read-only")
    (g,) = _r8(_scan(tmp_path / "calm", calm))["agent-prompt-injection"]
    assert g.priority > f.priority


def test_file_the_prompt_does_not_name_is_not_an_intake(tmp_path):
    text = _wf(f"""
- run: gh issue view 1 --json body > current.json
- uses: openai/codex-action@{SHA}
  with:
    allow-users: "*"
    prompt: Summarise the README.
""")
    assert not _r8(_scan(tmp_path, text))


@pytest.mark.parametrize(
    "command, name",
    [
        ('claude -p "Triage: $BODY" --dangerously-skip-permissions', "Claude Code"),
        ('npx -y @google/gemini-cli --yolo -p "Triage: $BODY"', "Gemini CLI"),
        ('codex exec --sandbox danger-full-access "$BODY"', "Codex"),
        ('copilot -p "$BODY" --allow-all-tools', "Copilot CLI"),
        ('opencode run "$BODY" --yolo', "opencode"),
        ('cursor-agent -p "$BODY" --force', "Cursor"),
    ],
)
def test_agents_started_from_a_script(tmp_path, command, name):
    text = _wf(f"""
- env:
    BODY: ${{{{ github.event.issue.body }}}}
    KEY: ${{{{ secrets.MODEL_KEY }}}}
  run: |
    {command}
""")
    report = _scan(tmp_path, text)
    found = _r8(report)
    assert found["agent-prompt-injection"][0].priority is Priority.P0
    assert f"'{name}'" in found["agent-open-trigger"][0].message
    assert report.attack_paths[0].title.startswith("agent-prompt-injection")


@pytest.mark.parametrize(
    "command",
    [
        "npm install -g @anthropic-ai/claude-code",
        "claude --version",
        "echo 'use claude -p to try it'",
        "cat docs/codex.md",
        "gemini-cli-docs build",
    ],
)
def test_scripts_that_only_mention_an_agent(command):
    assert agent_of(Step(name="s", line=1, key_path="", run=command)) is None


# -- the way out --------------------------------------------------------------------


def _then(step: str) -> str:
    return _wf(CLAUDE_OPEN + step)


def test_output_interpolated_into_a_script_is_code(tmp_path):
    text = _then("- run: echo ${{ steps.ai.outputs.structured_output }}\n")
    report = _scan(tmp_path, text)
    (f,) = _r8(report)["agent-output-injection"]
    assert f.base_severity is Severity.HIGH
    assert "AI agent 'anthropics/claude-code-action'" in f.message
    # One flaw, one finding: the general injection rule leaves it to R8.
    assert not [x for x in report.findings if x.kind == "indirect-injection"]


@pytest.mark.parametrize(
    "step, how",
    [
        ('eval "$ANSWER"', "is executed there"),
        ('bash -c "$ANSWER"', "is executed there"),
        ('gh issue edit 1 --add-label "$ANSWER"', "goes into a command"),
        ('curl -d "$ANSWER" https://example.com', "goes into a command"),
    ],
)
def test_output_used_through_a_variable(tmp_path, step, how):
    text = _then(
        "- env:\n    ANSWER: ${{ steps.ai.outputs.structured_output }}\n  run: |\n    "
        + step
        + "\n"
    )
    (f,) = _r8(_scan(tmp_path, text))["agent-output-injection"]
    assert how in f.message


@pytest.mark.parametrize(
    "step",
    [
        'echo "$ANSWER" >> "$GITHUB_STEP_SUMMARY"',
        'gh issue comment 1 --body "$ANSWER"',
        "[[ \"$ANSWER\" == 'bug' ]] && echo known",
    ],
)
def test_showing_the_answer_is_fine(tmp_path, step):
    text = _then(
        "- env:\n    ANSWER: ${{ steps.ai.outputs.structured_output }}\n  run: |\n    "
        + step
        + "\n"
    )
    assert "agent-output-injection" not in _r8(_scan(tmp_path, text))


def test_agent_decides_about_a_merge(tmp_path):
    text = _then(
        "- if: contains(steps.ai.outputs.structured_output, 'approve')\n"
        "  run: gh pr merge --auto 1\n"
    )
    (f,) = _r8(_scan(tmp_path, text))["agent-output-injection"]
    assert "decides whether this step runs" in f.message


def test_plain_model_call_has_no_tools_but_its_answer_is_followed(tmp_path):
    model = f"""
- uses: actions/ai-inference@{SHA}
  id: ai
  with:
    prompt: "Label this: ${{{{ github.event.issue.title }}}}"
"""
    assert not _r8(_scan(tmp_path / "a", _wf(model)))
    text = _wf(model + "- run: echo ${{ steps.ai.outputs.response }}\n")
    assert set(_r8(_scan(tmp_path / "b", text))) == {"agent-output-injection"}


def test_output_followed_into_another_job(tmp_path):
    text = _wf(CLAUDE_OPEN).replace(
        "    runs-on: ubuntu-latest\n",
        "    runs-on: ubuntu-latest\n    outputs:\n"
        "      answer: ${{ steps.ai.outputs.structured_output }}\n",
        1,
    )
    text += (
        "  apply:\n    needs: triage\n    runs-on: ubuntu-latest\n    permissions:\n"
        "      contents: write\n    steps:\n"
        "      - run: echo ${{ needs.triage.outputs.answer }}\n"
    )
    report = _scan(tmp_path, text)
    (f,) = _r8(report)["agent-output-injection"]
    assert f.job_name == "apply"
    path = next(p for p in report.attack_paths if "'apply'" in p.title)
    assert path.impact == ["push code, tags or releases with the job token"]


def test_agent_without_outsider_text_does_not_taint_its_output(tmp_path):
    text = _then("- run: echo ${{ steps.ai.outputs.structured_output }}\n").replace(
        "${{ github.event.issue.body }}", "the changelog"
    )
    assert "agent-output-injection" not in _r8(
        _scan(tmp_path, text.replace("issues:\n    types: [opened]", "workflow_dispatch:"))
    )


# -- settings -----------------------------------------------------------------------


def _claude(args: str) -> str:
    uses = UsesRef(raw="", name="anthropics/claude-code-action", version=SHA, line=1)
    agent = agent_of(Step(name="s", line=1, key_path="", uses=uses, with_={"claude_args": args}))
    assert agent is not None
    return agent.power


@pytest.mark.parametrize(
    "args",
    [
        "--dangerously-skip-permissions",
        "--permission-mode bypassPermissions",
        '--allowedTools "Bash"',
        '--allowedTools "Bash(*)"',
        '--allowedTools "Read,Bash(gh:*)"',
        '--allowedTools "Bash(python *)"',
    ],
)
def test_settings_that_open_the_shell(args):
    assert _claude(args)


@pytest.mark.parametrize(
    "args",
    [
        "",
        "--max-turns 5",
        '--allowedTools "Bash(gh issue view:*),Bash(gh label list)"',
        '--disallowedTools "Bash" --allowedTools "Read"',
        '--allowedTools "BashOutput,Read"',
    ],
)
def test_settings_that_do_not(args):
    assert _claude(args) == ""

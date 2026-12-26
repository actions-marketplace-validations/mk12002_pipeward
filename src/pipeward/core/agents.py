"""AI agents in GitHub workflows: which steps run one, who can start it, what it may do.

An agent reads its prompt and everything it is told to look at, and it cannot
tell the maintainer's instructions from a stranger's. So text that is harmless
data for a shell script is an instruction for an agent. This module only
describes agent steps; following data into and out of them is in
:mod:`pipeward.core.taint`, and the findings are in :mod:`pipeward.rules.agents`.

The facts per action (prompt inputs, outputs, access checks, default tools) were
read from each action's ``action.yml`` in December 2026.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pipeward.core.models import Step


@dataclass(frozen=True)
class _Spec:
    prompts: tuple[str, ...]
    outputs: tuple[str, ...]
    # Inputs that decide which tools the agent may use.
    tools: tuple[str, ...] = ()
    # The action itself refuses to start for users without write access ...
    checks_access: bool = False
    # ... unless one of these inputs opens it.
    opened_by: tuple[str, ...] = ()
    # A plain model call: text in, text out, no tools unless `tools` names some.
    model_only: bool = False
    # It approves every tool by itself unless a list of core tools limits it.
    approves_all: bool = False


_CLAUDE_PROMPTS = (
    "prompt",
    "direct_prompt",
    "override_prompt",
    "custom_instructions",
    "append_system_prompt",
    "system_prompt",
)
_CLAUDE_TOOLS = ("claude_args", "allowed_tools", "settings")

_CLAUDE_BASE = _Spec(_CLAUDE_PROMPTS, ("structured_output",), _CLAUDE_TOOLS)

# Keys in lower case: GitHub ignores case in action names.
AGENT_ACTIONS: dict[str, _Spec] = {
    "anthropics/claude-code-action": _Spec(
        _CLAUDE_PROMPTS,
        ("structured_output",),
        _CLAUDE_TOOLS,
        checks_access=True,
        opened_by=("allowed_non_write_users",),
    ),
    "anthropics/claude-code-base-action": _CLAUDE_BASE,
    "anthropics/claude-code-action/base-action": _CLAUDE_BASE,
    "google-github-actions/run-gemini-cli": _Spec(
        ("prompt",), ("summary",), ("settings",), approves_all=True
    ),
    "google-gemini/gemini-cli-action": _Spec(
        ("prompt",), ("summary",), ("settings_json",), approves_all=True
    ),
    "qwenlm/qwen-code-action": _Spec(
        ("prompt",), ("summary",), ("settings", "extra_args"), approves_all=True
    ),
    "openai/codex-action": _Spec(
        ("prompt",),
        ("final-message",),
        ("sandbox", "permission-profile", "safety-strategy", "codex-args"),
        checks_access=True,
        opened_by=("allow-users",),
    ),
    "actions/ai-inference": _Spec(
        ("prompt", "system-prompt", "input"),
        ("response",),
        ("copilot-allow-tools",),
        model_only=True,
    ),
    "austenstone/copilot-cli": _Spec(("prompt",), (), ("copilot-config",)),
    "augmentcode/augment-agent": _Spec(("instruction", "custom_context"), ()),
    "warpdotdev/oz-agent-action": _Spec(("prompt",), ()),
}

# An agent started from a script in non-interactive mode, at the start of a command.
_CLI_RE = re.compile(
    r"(?:^|[|;&(`]|\$\(|\b(?:do|then|else|npx|bunx|dlx|timeout\s+\S+|sudo)\s)\s*"
    r"(?:-y\s+|--yes\s+)?"
    r"(?:(?P<claude>(?:@anthropic-ai/)?claude(?:-code)?(?:@[\w.-]+)?)\b(?=[^|;&\n]*\s(?:-p|--print)\b)"
    r"|(?P<gemini>(?:@google/)?gemini(?:-cli)?(?:@[\w.-]+)?)\b(?=[^|;&\n]*\s(?:-p|--prompt|--yolo|-y)\b)"
    r"|(?P<codex>(?:@openai/)?codex(?:@[\w.-]+)?)\s+(?:[^|;&\n]*\s)?exec\b"
    r"|(?P<copilot>(?:@github/)?copilot(?:@[\w.-]+)?)\b(?=[^|;&\n]*\s(?:-p|--prompt)\b)"
    r"|(?P<cursor>cursor-agent)\b(?=[^|;&\n]*\s(?:-p|--print)\b)"
    r"|(?P<opencode>opencode)\s+run\b)",
    re.MULTILINE,
)
_CLI_NAMES = {
    "claude": "Claude Code",
    "gemini": "Gemini CLI",
    "codex": "Codex",
    "copilot": "Copilot CLI",
    "cursor": "Cursor",
    "opencode": "opencode",
}

# Settings that let the agent run whatever it decides to.
_BYPASS_RE = re.compile(
    r"--dangerously-skip-permissions|bypassPermissions|--dangerously-bypass-approvals-and-sandbox"
    r"|danger-full-access|--allow-all(?:-tools)?\b|--yolo\b|(?<!\S)--force\b"
)
_DENIED_TOOLS_RE = re.compile(
    r"--disallowed-?tools[= ]+(?:\"[^\"]*\"|'[^']*'|\S+)|\"(?:deny|exclude|excludeTools)\"\s*:\s*\[[^\]]*\]",
    re.IGNORECASE,
)
_SHELL_WORDS = (
    r"(?:gh|git|curl|wget|npm|npx|pnpm|yarn|bun|node|python3?|pip|bash|sh|env|make|docker|cat)"
)
_OPEN_SHELL_RE = re.compile(
    r"\bBash\b(?!\s*\()|\bBash\(\s*(?::?\*|" + _SHELL_WORDS + r"\s*:?\s*\*)\s*\)"
    r"|\brun_shell_command\b(?!\s*\()|\bShellTool\b(?!\s*\()|\bshell\b(?!\s*\()"
    r"|\brun_shell_command\(\s*" + _SHELL_WORDS + r"\s*\)"
)
# A prompt that names the thread by number or link: the agent has to open it itself.
NAMES_THREAD_RE = re.compile(
    r"github\.event\.(?:issue|pull_request|discussion)\.(?:number|html_url|url)\b"
    r"|github\.event\.number\b"
)
# Commands and tools with which an agent fetches the issue or pull request itself.
READS_THREAD_RE = re.compile(
    r"\bgh\s+(?:issue|pr)\s+(?:view|diff|list)\b|\bgh\s+(?:search|api)\b"
    r"|\bmcp__github\w*__(?:get_|list_|search_|issue_read|pull_request_read)"
    r"|\b(?:issue_read|pull_request_read|get_issue|get_pull_request|get_issue_comments)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Agent:
    """One step that runs an AI model or agent."""

    name: str
    prompts: tuple[str, ...] = ()  # names of the inputs that become the prompt
    outputs: tuple[str, ...] = ()
    cli: bool = False
    has_tools: bool = True
    power: str = ""  # why it can run any command, "" when its tools are limited
    read_only: bool = False  # a sandbox keeps it from writing or reaching the network
    # It refuses people without write access; `opened` names a setting that lifts that.
    checks_access: bool = False
    opened: str = ""
    # With no prompt it answers in the thread and reads all of it by itself.
    reads_thread: bool = False

    @property
    def open_to_all(self) -> bool:
        return not self.checks_access or bool(self.opened)


def agent_text(step: Step) -> str:
    """Everything in the step that tells the agent what to do and what it may use."""
    return "\n".join([step.run or "", *(str(v) for v in step.with_.values())])


def _power(texts: str, *, default_all: bool = False) -> str:
    texts = _DENIED_TOOLS_RE.sub(" ", texts)
    m = _BYPASS_RE.search(texts)
    if m:
        return f"'{m.group(0).strip()}' switches its permission checks off"
    m = _OPEN_SHELL_RE.search(texts)
    if m:
        return f"it may run shell commands freely ({m.group(0).strip()})"
    return "it approves every tool by itself, the shell included" if default_all else ""


def agent_of(step: Step) -> Agent | None:
    """The AI agent this step runs, or None."""
    if step.uses is not None:
        name = step.uses.name.lower()
        spec = AGENT_ACTIONS.get(name)
        if spec is None:
            return None
        settings = "\n".join(str(step.with_.get(k) or "") for k in spec.tools)
        opened = ""
        for key in spec.opened_by:
            if str(step.with_.get(key) or "").strip().strip("'\"") == "*":
                opened = f"{key}: '*'"
        # These pass --yolo; qwen-code-action has an input that turns it off.
        everything = (
            spec.approves_all
            and str(step.with_.get("approval_mode") or "yolo").strip() == "yolo"
            and not re.search(r"\bcoreTools\b|\"core\"\s*:", settings)
        )
        if name == "openai/codex-action":
            power = _power(settings)
            if not power and str(step.with_.get("safety-strategy") or "").strip() == "unsafe":
                power = "'safety-strategy: unsafe' leaves it full access to the runner"
        elif spec.model_only:
            power = _power(settings) if settings.strip() else ""
        else:
            power = _power(settings, default_all=everything)
        return Agent(
            name=step.uses.name,
            prompts=spec.prompts,
            outputs=spec.outputs,
            has_tools=not spec.model_only or bool(settings.strip()),
            power=power,
            read_only=name == "openai/codex-action"
            and str(step.with_.get("sandbox") or "").strip() == "read-only"
            and not power,
            checks_access=spec.checks_access,
            opened=opened,
            reads_thread=name == "anthropics/claude-code-action"
            and not any(str(step.with_.get(p) or "").strip() for p in spec.prompts),
        )
    if step.run:
        script = re.sub(r"\\\r?\n\s*", " ", step.run)
        m = _CLI_RE.search(script)
        if m:
            kind = next(k for k in _CLI_NAMES if m.group(k))
            command = script[m.start() :].split("\n", 1)[0]
            return Agent(name=_CLI_NAMES[kind], cli=True, power=_power(command))
    return None

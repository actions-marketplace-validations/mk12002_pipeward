"""Pipeward CLI.

    pipeward scan <path> [--format FMT[,FMT…]] [--out DIR] [--fail-on P0..P3]
                           [--fail-on-attack-path] [--require-complete]
                           [--platforms LIST]
                           [--exclude GLOB]... [--disable RULE|CHECK]...
                           [--trusted-actions PREFIX]... [--config FILE | --no-config]
                           [--baseline FILE] [--write-baseline FILE] [--quiet] [-v]
    pipeward fix <path> [--write] [--unsafe] [--exclude GLOB]...
    pipeward explain <check-or-rule>
    pipeward rules list [--checks]
    pipeward version

Exit codes: 0 success, 1 gate tripped (findings at/above --fail-on, or an
attack path with --fail-on-attack-path, or an incomplete scan with
--require-complete), 2 usage, configuration or fatal error.
"""

from __future__ import annotations

import argparse
import difflib
import os
import sys
from pathlib import Path

from pipeward import TOOL_NAME, __version__
from pipeward.core.baseline import BaselineError, load_baseline, render_baseline
from pipeward.core.config import ConfigError, FileConfig, find_config, load_config
from pipeward.core.engine import scan
from pipeward.core.models import Priority, ScanConfig, Severity
from pipeward.emitters import ALL_FORMATS, EMITTERS, FILENAMES
from pipeward.logging_config import configure_logging, get_logger
from pipeward.platforms import ALL_PLATFORMS
from pipeward.rules import all_rule_metas
from pipeward.rules.catalog import BY_KIND, FIXES, checks_for, references

logger = get_logger(__name__)

COMMANDS = ("scan", "fix", "explain", "rules", "update", "version")
VALID_PLATFORMS = set(ALL_PLATFORMS)
VALID_FORMATS = set(EMITTERS) | {"all", "none"}
_LINKED = (
    "error: {} is a symbolic link inside the scanned project, and the report would be written "
    "to where it points. Remove it or choose another path."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Static security analyzer for CI/CD pipeline definitions.",
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="scan a directory for pipeline security issues")
    p_scan.add_argument("path", nargs="?", default=".", help="directory to scan (default: cwd)")
    p_scan.add_argument(
        "--format",
        default=None,
        help=(
            "comma-separated report formats: json, html, sarif, md, github (annotations, "
            "also printed to stdout), gitlab (Code Quality), all (= json,html,sarif,md), "
            "none (no files; for hooks). Default: html"
        ),
    )
    p_scan.add_argument("--out", default=None, help="output directory (default: ./pipeward-report)")
    p_scan.add_argument(
        "--fail-on",
        choices=["P0", "P1", "P2", "P3"],
        default=None,
        help="exit 1 if any finding is at or above this priority",
    )
    p_scan.add_argument(
        "--fail-on-attack-path",
        action="store_true",
        help="exit 1 if any attack path is found",
    )
    p_scan.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 1 if no pipeline file was found or one could not be read",
    )
    p_scan.add_argument(
        "--platforms",
        default=None,
        help=f"comma-separated subset of: {','.join(ALL_PLATFORMS)}",
    )
    p_scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="exclude repo-relative paths matching GLOB (repeatable; adds to config)",
    )
    p_scan.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULE_OR_CHECK",
        help="turn off a rule (R6) or a single check (unverified-download); repeatable",
    )
    p_scan.add_argument(
        "--trusted-actions",
        action="append",
        default=[],
        metavar="PREFIX",
        help="treat uses: references with this prefix as first-party (repeatable)",
    )
    p_scan.add_argument(
        "--config", default=None, help="config file (default: <path>/.pipeward.yml)"
    )
    p_scan.add_argument("--no-config", action="store_true", help="ignore any config file")
    p_scan.add_argument(
        "--baseline", default=None, help="baseline file: matching findings are not scored or gated"
    )
    p_scan.add_argument(
        "--write-baseline",
        default=None,
        metavar="FILE",
        help="write every current finding to FILE as an accepted baseline",
    )
    p_scan.add_argument(
        "--advisory-db",
        default=None,
        metavar="FILE",
        help="use this known-vulnerable-action snapshot instead of the packaged one (see `pipeward update`)",
    )
    p_scan.add_argument("--quiet", action="store_true", help="suppress the console summary")
    p_scan.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="increase log verbosity (-v = info, -vv = debug); logs go to stderr",
    )

    p_fix = sub.add_parser("fix", help="auto-fix GitHub-family workflows (shows a diff by default)")
    p_fix.add_argument("path", nargs="?", default=".", help="directory to fix (default: cwd)")
    p_fix.add_argument("--write", action="store_true", help="apply the fixes in place")
    p_fix.add_argument(
        "--unsafe", action="store_true", help="also apply fixes that may change behaviour"
    )
    p_fix.add_argument(
        "--check",
        action="store_true",
        help="exit 1 if any fix is available (for CI / pre-commit); writes nothing",
    )
    p_fix.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip repo-relative paths matching GLOB (repeatable)",
    )

    p_explain = sub.add_parser("explain", help="explain a check (e.g. pwn-request) or rule (R1)")
    p_explain.add_argument("name", help="check kind or rule id")
    p_explain.add_argument(
        "--ai",
        action="store_true",
        help=(
            "add an AI note from your own provider key: Anthropic, OpenAI, Gemini, "
            "OpenRouter, Azure OpenAI or any OpenAI-compatible endpoint, detected "
            "from the usual env var (opt-in, online; never affects detection, "
            "scores or gating; no repository content is sent)"
        ),
    )
    p_explain.add_argument(
        "--ai-provider",
        metavar="NAME",
        help="anthropic | openai | gemini | openrouter | azure | openai-compatible "
        "(default: PIPEWARD_AI_PROVIDER, else auto-detect from API keys)",
    )
    p_explain.add_argument(
        "--ai-model",
        metavar="MODEL",
        help="model id (Azure: deployment name); default: PIPEWARD_AI_MODEL or a "
        "per-provider default",
    )

    p_rules = sub.add_parser("rules", help="rule catalog")
    p_rules.add_argument("action", choices=["list"], help="list all rules")
    p_rules.add_argument("--checks", action="store_true", help="list every individual check")

    p_update = sub.add_parser(
        "update", help="refresh the known-vulnerable-action advisory snapshot (online)"
    )
    p_update.add_argument(
        "--out",
        default=None,
        metavar="FILE",
        help="write the refreshed snapshot here (default: the user data dir)",
    )
    p_update.add_argument(
        "--check",
        action="store_true",
        help="only report how many advisories the current snapshot holds; fetch nothing",
    )

    sub.add_parser("version", help="print version")
    return parser


def _write_stdout(text: str) -> None:
    """Write UTF-8 regardless of the console code page (Windows cp1252)."""
    sys.stdout.flush()
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        buffer.write(text.encode("utf-8"))
        buffer.flush()
    else:  # pragma: no cover - replaced streams (pytest capsys) are text-only
        sys.stdout.write(text)


def _console(text: str) -> str:
    """Console-safe text: never let a non-encodable character crash a scan."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    return text.encode(encoding, "replace").decode(encoding, "replace")


def _say(text: str = "") -> None:
    print(_console(text))


def _split(values: list[str] | str | None) -> list[str]:
    if values is None:
        return []
    items = values if isinstance(values, list) else [values]
    return [v.strip() for item in items for v in str(item).split(",") if v.strip()]


def _load_file_config(args: argparse.Namespace, root: Path) -> FileConfig:
    if args.no_config:
        return FileConfig()
    if args.config:
        return load_config(Path(args.config))
    found = find_config(root)
    return load_config(found) if found else FileConfig()


def _planted_link(target: Path, out_dir: Path, names: list[str]) -> Path | None:
    """A link in the way of the report.

    A project can contain the output folder, or a file in it, as a link to somewhere
    else, so that scanning it would overwrite a file outside of it.
    """
    for name in names:
        if (out_dir / name).is_symlink():
            return out_dir / name
    root = Path(os.path.abspath(target))
    folder = Path(os.path.abspath(out_dir))
    while folder != root and root in folder.parents:
        if folder.is_symlink():
            return folder
        folder = folder.parent
    return None


def cmd_scan(args: argparse.Namespace) -> int:
    configure_logging(verbosity=args.verbose, quiet=args.quiet)
    root = Path(args.path)
    if not root.is_dir():
        print(f"error: not a directory: {args.path}", file=sys.stderr)
        return 2
    try:
        file_cfg = _load_file_config(args, root)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if file_cfg.path is not None:
        logger.info("using config %s", file_cfg.path)

    platforms = set(_split(args.platforms) or file_cfg.platforms or list(ALL_PLATFORMS))
    unknown = platforms - VALID_PLATFORMS
    if unknown:
        print(f"error: unknown platform(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    formats = _split(args.format) or file_cfg.formats or ["html"]
    bad = set(formats) - VALID_FORMATS
    if bad:
        print(f"error: unknown format(s): {', '.join(sorted(bad))}", file=sys.stderr)
        return 2
    if "all" in formats:
        formats = [f for f in formats if f != "all"] + [f for f in ALL_FORMATS if f not in formats]
    formats = list(dict.fromkeys(f for f in formats if f != "none"))

    baseline_path = args.baseline or file_cfg.baseline
    baseline: frozenset[str] = frozenset()
    if baseline_path and not args.write_baseline:
        bpath = Path(baseline_path)
        if not bpath.is_absolute() and file_cfg.path is not None and not args.baseline:
            bpath = file_cfg.path.parent / bpath
        if bpath.is_file():
            try:
                baseline = load_baseline(bpath)
            except BaselineError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
        elif args.baseline:
            print(f"error: baseline file not found: {baseline_path}", file=sys.stderr)
            return 2

    config = ScanConfig(
        platforms=frozenset(platforms),
        trusted_action_prefixes=tuple(file_cfg.trusted_actions + args.trusted_actions),
        quiet=args.quiet,
        exclude=tuple(file_cfg.exclude + _split(args.exclude)),
        disabled=frozenset(file_cfg.disable + _split(args.disable)),
        baseline=baseline,
        advisory_db_path=args.advisory_db,
    )
    report = scan(root, config)

    if args.write_baseline:
        baseline_out = Path(args.write_baseline)
        linked = _planted_link(root, baseline_out.parent, [baseline_out.name])
        if linked is not None:
            print(_LINKED.format(linked), file=sys.stderr)
            return 2
        baseline_out.write_text(render_baseline(report), encoding="utf-8", newline="\n")

    if args.out:
        out_dir = Path(args.out)
    elif file_cfg.out and file_cfg.path is not None:
        # Like `baseline:`, a config-file path is relative to the config file.
        out_dir = file_cfg.path.parent / file_cfg.out
    else:
        out_dir = Path("./pipeward-report")
    linked = _planted_link(root, out_dir, [FILENAMES[f] for f in formats])
    if linked is not None:
        print(_LINKED.format(linked), file=sys.stderr)
        return 2
    if formats:
        out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        path = out_dir / FILENAMES[fmt]
        content = EMITTERS[fmt](report)
        path.write_text(content, encoding="utf-8", newline="\n")
        written.append(path)
        if fmt == "github":
            _write_stdout(content)
    logger.info(
        "wrote %d report(s) to %s (score=%s, findings=%d)",
        len(written),
        out_dir,
        report.score,
        len(report.findings),
    )

    if not args.quiet:
        counts = report.priority_counts
        print(f"pipeward v{__version__} - scanned {len(report.files_scanned)} pipeline file(s)")
        print(
            f"score: {report.verdict} | "
            + " ".join(f"{p}:{counts[p]}" for p in ("P0", "P1", "P2", "P3"))
            + f" | attack paths: {len(report.attack_paths)}"
            + (f" | baselined: {len(report.baselined)}" if report.baselined else "")
        )
        if report.coverage_note:
            print(_console(f"warning: {report.coverage_note}"), file=sys.stderr)
        if report.findings:
            top = report.findings[0]
            sev = top.severity or top.base_severity
            print(
                _console(
                    f"top finding: [{top.priority.name if top.priority is not None else '-'}/"
                    f"{sev.name}] {top.rule_id} {top.kind} at {top.file_path}:{top.line}"
                )
            )
        if report.attack_paths:
            top_path = report.attack_paths[0]
            print(_console(f"top attack path: [{top_path.severity.name}] {top_path.title}"))
        for entry in report.skipped:
            if entry["reason"].startswith(("note:", "linked:")) and args.verbose == 0:
                continue
            print(f"warning: {entry['file']}: {entry['reason']}", file=sys.stderr)
        for path in written:
            print(f"wrote {path}")
        if args.write_baseline:
            print(
                f"wrote baseline {args.write_baseline} ({len(report.findings) + len(report.baselined)} finding(s))"
            )

    status = 0
    fail_on = args.fail_on or file_cfg.fail_on
    if fail_on is not None:
        threshold = Priority[fail_on]
        tripped = [
            f
            for f in report.findings
            if f.priority is not None and f.priority <= threshold and f.severity != Severity.INFO
        ]
        if tripped:
            if not args.quiet:
                print(
                    f"gate: {len(tripped)} finding(s) at or above {threshold.name} - failing",
                    file=sys.stderr,
                )
            status = 1
    if args.fail_on_attack_path and report.attack_paths:
        if not args.quiet:
            print(f"gate: {len(report.attack_paths)} attack path(s) - failing", file=sys.stderr)
        status = 1
    if (args.require_complete or file_cfg.require_complete) and report.coverage != "complete":
        if not args.quiet:
            print(f"gate: scan coverage is '{report.coverage}' - failing", file=sys.stderr)
        status = 1
    return status


def cmd_fix(args: argparse.Namespace) -> int:
    from pipeward.fix import fix_tree

    root = Path(args.path)
    if not root.is_dir():
        print(f"error: not a directory: {args.path}", file=sys.stderr)
        return 2
    results = fix_tree(root, unsafe=args.unsafe, exclude=tuple(_split(args.exclude)))
    applied = sum(len(r.applied) for r in results)
    for r in results:
        if r.changed:
            if args.check:
                print(_console(f"fixable: {r.path} ({len(r.applied)} fix(es))"))
            elif args.write:
                (root / r.path).write_text(r.fixed, encoding="utf-8", newline="\n")
            else:
                sys.stdout.write(r.diff())
        for item in r.skipped:
            print(f"needs manual fix: {r.path}: {item}", file=sys.stderr)
    changed = sum(1 for r in results if r.changed)
    if args.check:
        print(f"{applied} fix(es) available in {changed} file(s)", file=sys.stderr)
        return 1 if applied else 0
    verb = "applied" if args.write else "proposed (re-run with --write to apply)"
    print(f"{applied} fix(es) {verb} in {changed} file(s)", file=sys.stderr)
    return 0


def _user_data_dir() -> Path:
    import os

    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "pipeward"


def cmd_update(out: str | None, check_only: bool) -> int:
    """Refresh the known-vulnerable-action advisory snapshot from the GitHub
    Advisory Database. The scan itself stays offline; only this command fetches."""
    from pipeward.core.advisories import load_advisories
    from pipeward.update import DEFAULT_SNAPSHOT_NAME, fetch_action_advisories

    if check_only:
        current = load_advisories()
        _say(f"current snapshot: {len(current)} advisories in the packaged snapshot")
        return 0
    target = Path(out) if out else _user_data_dir() / DEFAULT_SNAPSHOT_NAME
    try:
        count = fetch_action_advisories(target)
    except Exception as exc:  # noqa: BLE001 - surface any network/parse failure as exit 2
        print(f"error: could not refresh advisories: {exc}", file=sys.stderr)
        return 2
    _say(f"wrote {count} advisories to {target}")
    _say(f'use it with: {TOOL_NAME} scan . --advisory-db "{target}"')
    return 0


def cmd_explain(
    name: str,
    ai: bool = False,
    ai_provider: str | None = None,
    ai_model: str | None = None,
) -> int:
    check = BY_KIND.get(name.lower())
    metas = {m.rule_id: m for m in all_rule_metas()}
    if check is not None:
        meta = metas[check.rule_id]
        _say(f"{check.kind}  ({check.rule_id} — {meta.name})")
        _say(f"  {check.title}")
        _say(f"  platforms: {check.platforms}")
        _say(f"  standards: {check.owasp} · {check.cwe}")
        if check.autofix:
            _say(f"  autofix:   pipeward fix ({check.autofix})")
        print()
        _say(f"  {check.explanation}")
        print()
        _say(f"  How to fix: {FIXES[check.kind]}")
        _say(f"  False-positive note ({check.rule_id}): {meta.fp_note}")
        _say(f"  Suppress inline: # pipeward: ignore[{check.kind}]")
        refs = references(check)
        if refs:
            _say("  References:")
            for url in refs:
                _say(f"    - {url}")
        if ai:
            print()
            from pipeward import ai as ai_notes

            _say(
                ai_notes.explain(
                    check.kind,
                    check.title,
                    check.explanation,
                    provider=ai_provider,
                    model=ai_model,
                )
            )
        return 0
    rule_meta = metas.get(name.upper())
    if rule_meta is not None:
        _say(f"{rule_meta.rule_id}  {rule_meta.name}")
        _say(f"  {rule_meta.summary}")
        _say(f"  FP note: {rule_meta.fp_note}")
        _say("  checks:")
        for c in checks_for(rule_meta.rule_id):
            _say(f"    {c.kind:30} {c.title}")
        return 0
    print(
        f"error: unknown check or rule: {name} (see `pipeward rules list --checks`)",
        file=sys.stderr,
    )
    return 2


def cmd_rules_list(show_checks: bool) -> int:
    for meta in all_rule_metas():
        _say(f"{meta.rule_id}  {meta.name}")
        _say(f"    {meta.summary}")
        _say(f"    FP note: {meta.fp_note}")
        if show_checks:
            for c in checks_for(meta.rule_id):
                _say(f"      - {c.kind:30} {c.owasp:12} {c.title}")
        print()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    if argv and not argv[0].startswith("-") and argv[0] not in COMMANDS:
        close = difflib.get_close_matches(argv[0], COMMANDS, n=1)
        hint = f"did you mean '{close[0]}'?" if close else f"choose from {', '.join(COMMANDS)}"
        print(_console(f"error: unknown command '{argv[0]}': {hint}"), file=sys.stderr)
        return 2
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "fix":
        return cmd_fix(args)
    if args.command == "explain":
        return cmd_explain(
            args.name, ai=args.ai, ai_provider=args.ai_provider, ai_model=args.ai_model
        )
    if args.command == "rules":
        return cmd_rules_list(args.checks)
    if args.command == "update":
        return cmd_update(args.out, args.check)
    if args.command == "version":
        print(f"{TOOL_NAME} {__version__}")
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

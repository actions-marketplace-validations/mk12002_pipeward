"""Project configuration: ``.portcullis.yml`` at the scan root (or ``--config``).

Every key is optional; command-line flags override file values::

    exclude:            # repo-relative globs (fnmatch; ** and dir/ prefixes ok)
      - tests/fixtures/**
    disable: [R6, unverified-download]   # rule ids or check kinds
    platforms: [github, gitlab]
    trusted-actions: [my-org/]           # treated as first-party for pinning
    fail-on: P1
    baseline: .portcullis-baseline.json
    format: [sarif, md]
    out: ./portcullis-report

Unknown keys are an error (a typo must never silently disable a policy).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from portcullis.platforms.base import ParseError, load_yaml

CONFIG_NAMES = (".portcullis.yml", ".portcullis.yaml")
KNOWN_KEYS = {
    "exclude",
    "disable",
    "platforms",
    "trusted-actions",
    "fail-on",
    "baseline",
    "format",
    "out",
}
PRIORITIES = {"P0", "P1", "P2", "P3"}


class ConfigError(Exception):
    """Invalid configuration file; the CLI reports it and exits 2."""


@dataclass
class FileConfig:
    path: Path | None = None
    exclude: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    platforms: list[str] | None = None
    trusted_actions: list[str] = field(default_factory=list)
    fail_on: str | None = None
    baseline: str | None = None
    formats: list[str] | None = None
    out: str | None = None


def find_config(root: Path) -> Path | None:
    for name in CONFIG_NAMES:
        candidate = root / name
        if candidate.is_file():
            return candidate
    return None


def _str_list(value: Any, key: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str | int | float) for v in value):
        return [str(v) for v in value]
    raise ConfigError(f"'{key}' must be a string or a list of strings")


def load_config(path: Path) -> FileConfig:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    if not text.strip():
        return FileConfig(path=path)
    try:
        data = load_yaml(text, str(path))
    except ParseError as exc:
        raise ConfigError(str(exc)) from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    unknown = sorted(str(k) for k in data if str(k) not in KNOWN_KEYS)
    if unknown:
        raise ConfigError(
            f"{path}: unknown key(s): {', '.join(unknown)} (known: {', '.join(sorted(KNOWN_KEYS))})"
        )
    cfg = FileConfig(path=path)
    cfg.exclude = _str_list(data.get("exclude"), "exclude")
    cfg.disable = _str_list(data.get("disable"), "disable")
    if "platforms" in data:
        cfg.platforms = _str_list(data["platforms"], "platforms")
    cfg.trusted_actions = _str_list(data.get("trusted-actions"), "trusted-actions")
    if data.get("fail-on") is not None:
        fail_on = str(data["fail-on"]).upper()
        if fail_on not in PRIORITIES:
            raise ConfigError(f"{path}: fail-on must be one of P0, P1, P2, P3")
        cfg.fail_on = fail_on
    if data.get("baseline") is not None:
        cfg.baseline = str(data["baseline"])
    if "format" in data:
        cfg.formats = _str_list(data["format"], "format")
    if data.get("out") is not None:
        cfg.out = str(data["out"])
    return cfg

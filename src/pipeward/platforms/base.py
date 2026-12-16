"""Platform abstraction and shared YAML helpers.

Adding a platform = subclassing ``Platform`` and emitting the normalized
``Pipeline`` model. Parsers must never execute pipeline content and must
preserve line numbers for the evidence model (hence ruamel.yaml round-trip
loading, which annotates every node with its source position).
"""

from __future__ import annotations

import io
import re
from abc import ABC, abstractmethod
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.constructor import RoundTripConstructor
from ruamel.yaml.nodes import MappingNode, SequenceNode

from pipeward.core.models import Pipeline

# Pipeward parses pipeline files from untrusted repositories, so its parser
# is hardened against denial-of-service. ruamel's round-trip loader keeps YAML
# aliases as shared references (parsing stays fast), but a "billion laughs"
# alias bomb — a handful of anchors that each reference the previous one many
# times — explodes when downstream code traverses the graph (e.g. str() on an
# env value). Counting source aliases can't tell "60 jobs sharing one anchor"
# (safe, linear) from "8 nested anchors" (a bomb, exponential), so instead we
# measure the actual expanded size with a bounded walk and refuse anything past
# the budget. Legit pipelines expand to a few thousand nodes; the budget is
# orders of magnitude above that, and the walk short-circuits so a bomb costs
# at most `MAX_YAML_NODES` work, never its full (astronomical) expansion.
MAX_YAML_NODES = 2_000_000
_ALIAS_RE = re.compile(r"(?<![\w*])\*[A-Za-z0-9_][\w.-]*")


def _within_node_budget(root: Any, budget: int) -> bool:
    """Walk the parsed structure counting every visit (shared aliases counted
    each time they appear, exactly as downstream traversal would hit them).
    Return False as soon as the count or the working set exceeds ``budget`` so
    both time and memory stay bounded on a malicious alias bomb."""
    stack = [root]
    count = 0
    while stack:
        node = stack.pop()
        count += 1
        if count > budget:
            return False
        if isinstance(node, dict):
            children: Any = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        for child in children:
            stack.append(child)
            if len(stack) > budget:
                return False
    return True


class ParseError(Exception):
    """Raised when a pipeline file cannot be parsed; the engine converts this
    into a warning plus a LOW finding rather than crashing the scan."""


class Platform(ABC):
    """One CI system. ``matches`` selects files; ``parse`` normalizes them."""

    name: str = ""

    @abstractmethod
    def matches(self, rel_path: str) -> bool:
        """Whether a repo-relative POSIX path is a pipeline file of this platform."""

    @abstractmethod
    def parse(self, text: str, rel_path: str) -> Pipeline:
        """Parse file content into the normalized model. Raises ParseError."""

    def candidate(self, rel_path: str) -> bool:
        """A path that *may* be a pipeline of this platform (no fixed file name):
        it is scanned only if ``sniff`` recognizes its content."""
        return False

    def sniff(self, text: str) -> bool:
        """Whether a candidate file's content is a pipeline of this platform."""
        return False


class _LastWinsConstructor(RoundTripConstructor):
    """Duplicate mapping keys: keep the *last* value, as GitLab (Ruby Psych),
    Azure and most YAML consumers do, and record each duplicate.

    ruamel keeps the first value by default; analyzing the first while the CI
    system runs the last would let a harmless duplicate hide a malicious one.
    """

    def check_mapping_key(
        self, node: Any, key_node: Any, mapping: Any, key: Any, value: Any
    ) -> bool:
        if key in mapping:
            dups = self.__dict__.setdefault("duplicates", [])
            dups.append((str(key), key_node.start_mark.line + 1))
            del mapping[key]
        return True

    def flatten_mapping(self, node: Any) -> Any:
        """Several `<<:` merge keys in one mapping (a common GitLab idiom) are
        folded into one `<<: [...]`. GitLab applies them in order, so a later
        merge overrides an earlier one; in a merge sequence the earlier entry
        wins, hence the reversed order. ruamel would otherwise refuse the file."""
        merges = [
            (i, v) for i, (k, v) in enumerate(node.value) if k.tag == "tag:yaml.org,2002:merge"
        ]
        if len(merges) > 1:
            items: list[Any] = []
            for _, value in reversed(merges):
                if isinstance(value, SequenceNode):
                    items.extend(value.value)
                elif isinstance(value, MappingNode):
                    items.append(value)
            first_key = node.value[merges[0][0]][0]
            combined = SequenceNode(
                "tag:yaml.org,2002:seq", items, first_key.start_mark, first_key.end_mark
            )
            drop = {i for i, _ in merges[1:]}
            node.value = [
                (k, combined) if i == merges[0][0] else (k, v)
                for i, (k, v) in enumerate(node.value)
                if i not in drop
            ]
        return super().flatten_mapping(node)


_YAML_NOTES: ContextVar[list[str] | None] = ContextVar("pipeward_yaml_notes", default=None)


@contextmanager
def collect_yaml_notes() -> Iterator[list[str]]:
    """Collect notes (e.g. duplicate keys) raised by load_yaml in this block."""
    notes: list[str] = []
    token = _YAML_NOTES.set(notes)
    try:
        yield notes
    finally:
        _YAML_NOTES.reset(token)


def load_yaml(text: str, rel_path: str) -> Any:
    """Round-trip-load YAML so every node carries line/column info.

    Multi-document files: only the first document is analyzed (recorded as a
    pipeline warning by callers that care).
    """
    yaml = YAML(typ="rt")
    yaml.preserve_quotes = True
    yaml.Constructor = _LastWinsConstructor
    try:
        docs = list(yaml.load_all(io.StringIO(text)))
    except Exception as exc:  # ruamel raises many error types (incl. RecursionError)
        raise ParseError(f"{rel_path}: YAML parse error: {exc}") from exc
    notes = _YAML_NOTES.get()
    if notes is not None:
        for key, line in getattr(yaml.constructor, "duplicates", []):
            notes.append(
                f"duplicate key '{key}' at line {line}: the last value is analyzed, as GitLab "
                "and Azure use it (GitHub rejects workflows with duplicate keys)"
            )
    docs = [d for d in docs if d is not None]
    if not docs:
        raise ParseError(f"{rel_path}: empty or null YAML document")
    doc = docs[0]
    # Only alias-bearing files can expand, so skip the walk when there are none.
    if _ALIAS_RE.search(text) and not _within_node_budget(doc, MAX_YAML_NODES):
        raise ParseError(
            f"{rel_path}: refused — YAML expands beyond {MAX_YAML_NODES} nodes "
            "(possible alias-expansion / billion-laughs denial-of-service). "
            "Not parsed."
        )
    return doc


def key_line(node: Any, key: Any, default: int = 1) -> int:
    """1-based line of ``key`` inside a ruamel mapping node."""
    try:
        return int(node.lc.data[key][0]) + 1
    except Exception:
        return node_line(node, default)


def value_line(node: Any, key: Any, default: int = 1) -> int:
    """1-based line of the *value* for ``key`` in a ruamel mapping node."""
    try:
        return int(node.lc.data[key][2]) + 1
    except Exception:
        return key_line(node, key, default)


def item_line(seq: Any, index: int, default: int = 1) -> int:
    """1-based line of a sequence item."""
    try:
        return int(seq.lc.data[index][0]) + 1
    except Exception:
        return node_line(seq, default)


def node_line(node: Any, default: int = 1) -> int:
    """1-based line of a node itself."""
    try:
        return int(node.lc.line) + 1
    except Exception:
        return default


def as_str_dict(value: Any) -> dict[str, Any]:
    """Coerce a YAML mapping into {str: scalar} without failing on odd shapes."""
    if not isinstance(value, dict):
        return {}
    return {str(k): v for k, v in value.items()}

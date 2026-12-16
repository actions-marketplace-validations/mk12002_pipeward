"""Helpers shared across rule modules."""

from __future__ import annotations

import math
import re
from collections import Counter

from pipeward.core.models import Confidence, Pipeline

SECRETISH_NAME_RE = re.compile(
    r"(?i)(secret|token|passwd|password|api[_-]?key|access[_-]?key|private[_-]?key|credential)"
)


def capped_confidence(pipeline: Pipeline, confidence: Confidence) -> Confidence:
    """Best-effort parses (Jenkins/Groovy) never claim HIGH confidence."""
    if pipeline.fidelity == "best-effort":
        return min(confidence, Confidence.MEDIUM)
    return confidence


def shannon_entropy(value: str) -> float:
    """Bits per character; used for plaintext-secret heuristics."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")


def looks_high_entropy(value: str) -> bool:
    """Heuristic for a hardcoded credential-shaped string.

    Deliberately conservative (length >= 16, entropy >= 3.5, mixed character
    classes, not an expression); false positives on hashes/IDs are expected
    and are confidence-marked by the caller, never asserted as certain.
    """
    v = value.strip()
    if _PRIVATE_KEY_RE.search(v):
        return True  # an embedded PEM private key, whatever its length
    if "\n" in v:
        # A token is one line. Multi-line values are scripts, lists or
        # NAME=vault/path mappings (e.g. get-vault-secrets inputs), not secrets.
        return False
    if len(v) < 16 or len(v) > 512:
        return False
    if "${{" in v or v.startswith("$") or " " in v:
        return False
    # Paths, lists, URLs, and image refs are common high-entropy non-secrets
    # (e.g. "linux/amd64,linux/arm64", a project URL). A real credential is a
    # single opaque token, so reject values carrying these structural chars.
    if any(c in v for c in ("/", ",", "://", "\\")):
        return False
    classes = sum(
        1 for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]") if re.search(pattern, v)
    )
    return classes >= 3 and shannon_entropy(v) >= 3.5


# Keys whose values are structurally never secrets — excluded from plaintext
# scanning to cut false positives on real workflows (job/artifact names,
# image platforms, URLs, refs). Matched case-insensitively.
NON_SECRET_KEYS = frozenset(
    {
        "name",
        "platforms",
        "platform",
        "url",
        "project-url",
        "homepage",
        "repository",
        "image",
        "images",
        "tags",
        "tag",
        "path",
        "paths",
        "working-directory",
        "runs-on",
        "container",
        "title",
        "description",
        "ref",
        "branch",
        "tag-name",
        "version",
        "id",
        "uses",
        "runner",
        "labels",
    }
)


# Identifier-shaped key names: the value names or locates something, it is not
# a credential (ARTIFACT_NAME, AppRegistrationClientId, TenantId…). Client and
# tenant IDs are public identifiers; the matching secret has its own key.
_NON_SECRET_LAST_WORDS = frozenset(
    {
        "name", "names", "id", "ids", "guid", "uuid", "path", "dir", "directory", "file",
        "url", "uri", "version", "tag", "ref", "branch", "sha", "hash", "digest",
        "checksum", "image", "os", "arch", "platform", "flags", "mode", "level", "label",
        "labels", "pool", "channel", "configuration", "config", "target", "godebug",
    }
)  # fmt: skip
_KEY_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


def is_non_secret_key(key: str) -> bool:
    key = key.strip()
    if key.lower() in NON_SECRET_KEYS:
        return True
    words = _KEY_WORD_RE.findall(key)
    return bool(words) and words[-1].lower() in _NON_SECRET_LAST_WORDS


def redact(key: str, value: str) -> str:
    """Evidence text for a detected plaintext secret — value never included."""
    return f"{key}: [REDACTED — {len(value)} chars, high-entropy value]"

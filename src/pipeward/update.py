"""Refresh the known-vulnerable-action advisory snapshot from the GitHub
Advisory Database. Used only by ``pipeward update`` — a scan never touches the
network. Kept out of ``core`` so the scan path never imports a network module.

The GitHub REST API ``/advisories?ecosystem=actions`` returns reviewed
advisories for GitHub Actions. We distil each into the compact record the
scanner matches against (see ``core.advisories``).
"""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_SNAPSHOT_NAME = "action_advisories.json"
_API = "https://api.github.com/advisories?ecosystem=actions&per_page=100"
_USER_AGENT = "pipeward-advisory-updater"


def _severity(value: str) -> str:
    v = (value or "").lower()
    return v if v in ("critical", "high", "moderate", "medium", "low") else "high"


def _first_fixed(vuln: dict) -> str:
    fixed = vuln.get("first_patched_version")
    if isinstance(fixed, dict):
        return str(fixed.get("identifier", "")) or ""
    return str(fixed or "")


def _distil(advisory: dict) -> list[dict]:
    """One GitHub advisory can cover several actions; emit one record each."""
    out: list[dict] = []
    ghsa = str(advisory.get("ghsa_id", ""))
    cve = str(advisory.get("cve_id") or "")
    severity = _severity(advisory.get("severity", ""))
    summary = str(advisory.get("summary", "")).strip()
    url = str(advisory.get("html_url") or f"https://github.com/advisories/{ghsa}")
    for vuln in advisory.get("vulnerabilities") or []:
        pkg = vuln.get("package") or {}
        name = str(pkg.get("name", "")).strip()
        if not name or (pkg.get("ecosystem") or "").lower() != "actions":
            continue
        out.append(
            {
                "action": name,
                "id": ghsa,
                "cve": cve,
                "severity": severity,
                "introduced": "0",
                "fixed": _first_fixed(vuln),
                # The REST feed does not say whether tags were re-pointed; be
                # conservative and treat only version ranges as authoritative.
                "tags_poisoned": False,
                "summary": summary,
                "url": url,
            }
        )
    return out


def _fetch_page(url: str) -> tuple[list[dict], str | None]:
    import urllib.request

    # Only ever speak HTTPS. The first URL is a fixed constant; later URLs come
    # from GitHub's Link header, so refuse any non-https scheme defensively.
    if not url.lower().startswith("https://"):
        raise ValueError(f"refusing non-https advisory URL: {url!r}")
    req = urllib.request.Request(
        url, headers={"accept": "application/json", "user-agent": _USER_AGENT}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310  # nosec B310
        data = json.loads(resp.read().decode("utf-8"))
        link = resp.headers.get("Link", "")
    nxt = None
    for part in link.split(","):
        if 'rel="next"' in part:
            nxt = part[part.find("<") + 1 : part.find(">")]
    return (data if isinstance(data, list) else []), nxt


def fetch_action_advisories(out_path: Path, *, max_pages: int = 20) -> int:
    """Fetch, distil and write the snapshot. Returns the advisory count.

    Keeps the records that ship in the packaged snapshot (they carry
    ``tags_poisoned`` incident detail the REST feed lacks) and merges the fetched
    ones on top, de-duplicating by (action, id)."""
    from pipeward.core.advisories import load_advisories

    records: dict[tuple[str, str], dict] = {}
    # Seed with the packaged snapshot so curated incident entries survive.
    for adv in load_advisories():
        records[(adv.action, adv.id)] = {
            "action": adv.action,
            "id": adv.id,
            "cve": adv.cve,
            "severity": adv.severity,
            "introduced": adv.introduced,
            "fixed": adv.fixed,
            "tags_poisoned": adv.tags_poisoned,
            "summary": adv.summary,
            "url": adv.url,
        }
    url: str | None = _API
    pages = 0
    while url and pages < max_pages:
        page, url = _fetch_page(url)
        for advisory in page:
            for rec in _distil(advisory):
                records[(rec["action"].lower(), rec["id"])] = rec
        pages += 1

    advisories = sorted(records.values(), key=lambda r: (r["action"], r["id"]))
    import datetime

    snapshot = {
        "schema": 1,
        "source": "GitHub Advisory Database (ecosystem: actions), refreshed by `pipeward update`",
        "generated": datetime.date.today().isoformat(),
        "advisories": advisories,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return len(advisories)

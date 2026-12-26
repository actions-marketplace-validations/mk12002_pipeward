"""Refresh the known-vulnerable-action advisory snapshot from the GitHub
Advisory Database. Used only by ``pipeward update`` — a scan never touches the
network. Kept out of ``core`` so the scan path never imports a network module.

The GitHub REST API ``/advisories?ecosystem=actions`` returns reviewed
advisories for GitHub Actions. We distil each into the compact record the
scanner matches against (see ``core.advisories``).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

DEFAULT_SNAPSHOT_NAME = "action_advisories.json"
_API = "https://api.github.com/advisories?ecosystem=actions&per_page=100"
_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_EPSS = "https://api.first.org/data/v1/epss?cve="
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_USER_AGENT = "pipeward-advisory-updater"


def _severity(value: str) -> str:
    v = (value or "").lower()
    return v if v in ("critical", "high", "moderate", "medium", "low") else "high"


def _first_fixed(vuln: dict) -> str:
    fixed = vuln.get("first_patched_version")
    if isinstance(fixed, dict):
        return str(fixed.get("identifier", "")) or ""
    return str(fixed or "")


_BOUND_RE = re.compile(r"(>=|<=|>|<|=)\s*([0-9A-Za-z.+-]+)")


def _bounds(vuln: dict) -> tuple[str, str, str]:
    """(introduced, fixed, last affected) from a GitHub advisory's range text,
    e.g. ``>= 4.0.0, < 4.1.3``, ``<= 5`` or ``= 1.2.0``."""
    introduced, fixed, last = "0", _first_fixed(vuln), ""
    for op, version in _BOUND_RE.findall(str(vuln.get("vulnerable_version_range") or "")):
        if op in (">=", ">"):
            introduced = version
        elif op == "<":
            fixed = fixed or version
        elif op == "<=":
            last = version
        else:
            introduced = last = version
    return introduced, fixed, "" if fixed else last


def _action_name(name: str) -> str:
    return name.strip().removeprefix("https://github.com/")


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
        name = _action_name(str(pkg.get("name", "")))
        if not name or (pkg.get("ecosystem") or "").lower() != "actions":
            continue
        introduced, fixed, last = _bounds(vuln)
        out.append(
            {
                "action": name,
                "id": ghsa,
                "cve": cve,
                "severity": severity,
                "introduced": introduced,
                "fixed": fixed,
                "last_affected": last,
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


def _fetch_json(url: str) -> dict:
    import urllib.request

    req = urllib.request.Request(
        url, headers={"accept": "application/json", "user-agent": _USER_AGENT}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310  # nosec B310
        data = json.loads(resp.read().decode("utf-8"))
    return data if isinstance(data, dict) else {}


def exploitation(cves: set[str], known: dict[str, dict] | None = None) -> dict[str, dict]:
    """What CISA (KEV catalog) and FIRST (EPSS scores) say about these CVEs.

    ``{"CVE-2025-30066": {"kev": "2025-03-18", "epss": 0.776}}``. A source that
    cannot be reached leaves the values in ``known`` as they are: old data is
    better than none, and it must not stop the advisory refresh.
    """
    wanted = sorted(c for c in cves if _CVE_RE.match(c))
    out = {c: dict((known or {}).get(c, {})) for c in wanted}
    try:
        listed = {v["cveID"]: v["dateAdded"] for v in _fetch_json(_KEV)["vulnerabilities"]}
        for cve in wanted:
            out[cve].pop("kev", None)
            if cve in listed:
                out[cve]["kev"] = str(listed[cve])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    for i in range(0, len(wanted), 50):
        try:
            for row in _fetch_json(_EPSS + ",".join(wanted[i : i + 50]))["data"]:
                if row["cve"] in out:
                    out[row["cve"]]["epss"] = round(float(row["epss"]), 3)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return {cve: facts for cve, facts in out.items() if facts}


def fetch_action_advisories(out_path: Path, *, max_pages: int = 20) -> int:
    """Fetch, distil and write the snapshot. Returns the advisory count.

    Starts from the packaged snapshot and merges the fetched records on top, one
    per (action, id, first affected version). A packaged record that carries
    ``tags_poisoned`` is kept as it is, because the feed lacks that detail."""
    from pipeward.core.advisories import load_advisories

    records: dict[tuple[str, str, str], dict] = {}
    known: dict[str, dict] = {}
    curated: set[tuple[str, str]] = set()
    # Seed with the packaged snapshot so curated incident entries survive.
    for adv in load_advisories():
        if adv.tags_poisoned:
            curated.add((adv.action, adv.id))
        if adv.cve and (adv.exploited or adv.epss):
            known[adv.cve] = {"kev": adv.exploited} if adv.exploited else {}
            known[adv.cve]["epss"] = adv.epss
        records[(adv.action, adv.id, adv.introduced)] = {
            "action": adv.action,
            "id": adv.id,
            "cve": adv.cve,
            "severity": adv.severity,
            "introduced": adv.introduced,
            "fixed": adv.fixed,
            "last_affected": adv.last_affected,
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
                name = rec["action"].lower()
                if (name, rec["id"]) not in curated:
                    records[(name, rec["id"], rec["introduced"])] = rec
        pages += 1

    advisories = sorted(
        records.values(), key=lambda r: (r["action"].lower(), r["id"], r["introduced"])
    )
    import datetime

    snapshot = {
        "schema": 1,
        "source": "GitHub Advisory Database (ecosystem: actions), refreshed by `pipeward update`",
        "generated": datetime.date.today().isoformat(),
        "exploitation": exploitation({r["cve"] for r in advisories}, known),
        "advisories": advisories,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return len(advisories)

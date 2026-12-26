"""Rebuild the packaged advisory snapshot from the OSV export.

    python scripts/build_advisory_snapshot.py            # download and write
    python scripts/build_advisory_snapshot.py --check    # fail if old or tiny

OSV publishes the GitHub Advisory Database as one file per ecosystem, so this
needs no token and no paging. CISA's Known Exploited Vulnerabilities catalog and
FIRST's EPSS scores add what is known about real attacks. Records marked ``tags_poisoned`` in the current
snapshot are kept as they are: that detail comes from incident reports, not
from the database. Run it before every release; the release workflow runs
``--check``.
"""

from __future__ import annotations

import argparse
import datetime
import io
import json
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pipeward.update import exploitation  # noqa: E402

SNAPSHOT = ROOT / "src" / "pipeward" / "data" / "action_advisories.json"
OSV_EXPORT = "https://osv-vulnerabilities.storage.googleapis.com/GitHub%20Actions/all.zip"
MIN_ADVISORIES = 50
MAX_AGE_DAYS = 45

NOTE = (
    "Offline snapshot shipped with Pipeward. Refresh with `pipeward update`. Each entry lists an "
    "action, the versions affected by a published advisory or a known supply-chain compromise, and "
    "the first fixed version. 'last_affected' is the last bad version when no fix exists. "
    "'exploitation' holds, per CVE, the day CISA added it to the Known Exploited Vulnerabilities "
    "catalog ('kev') and the EPSS score published by FIRST (first.org/epss). "
    "'tags_poisoned' means the incident rewrote existing git tags and a moving tag cannot be trusted."
)


def from_osv(raw: bytes) -> list[dict]:
    """One record per action and affected range; withdrawn advisories are left out."""
    records: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for member in archive.namelist():
            adv = json.loads(archive.read(member))
            if adv.get("withdrawn"):
                continue
            cve = next((a for a in adv.get("aliases", []) if a.startswith("CVE-")), "")
            severity = str(adv.get("database_specific", {}).get("severity", "high")).lower()
            for affected in adv.get("affected", []):
                if affected["package"]["ecosystem"] != "GitHub Actions":
                    continue
                bounds = [
                    {k: v for event in rng["events"] for k, v in event.items()}
                    for rng in affected.get("ranges", [])
                    if rng["type"] == "ECOSYSTEM"
                ]
                if not bounds:
                    bounds = [
                        {"introduced": v, "last_affected": v} for v in affected.get("versions", [])
                    ]
                known = affected.get("database_specific", {}).get(
                    "last_known_affected_version_range", ""
                )
                for bound in bounds:
                    fixed, last = bound.get("fixed", ""), bound.get("last_affected", "")
                    limit = re.match(r"(<=?)\s*(\S+)", known)
                    if limit and not fixed and not last:
                        fixed, last = (limit[2], "") if limit[1] == "<" else ("", limit[2])
                    records.append(
                        {
                            "action": affected["package"]["name"].removeprefix(
                                "https://github.com/"
                            ),
                            "id": adv["id"],
                            "cve": cve,
                            "severity": severity,
                            "introduced": bound.get("introduced", "0"),
                            "fixed": fixed,
                            "last_affected": last,
                            "tags_poisoned": False,
                            "summary": " ".join(
                                re.sub(r"[^\x20-\x7e]", " ", adv.get("summary", "")).split()
                            ),
                            "url": f"https://github.com/advisories/{adv['id']}",
                        }
                    )
    return records


def build(raw: bytes, current: dict) -> dict:
    curated = [a for a in current["advisories"] if a.get("tags_poisoned")]
    seen = {(a["action"].lower(), a["id"]) for a in curated}
    fresh = [a for a in from_osv(raw) if (a["action"].lower(), a["id"]) not in seen]
    advisories = sorted(
        curated + fresh, key=lambda a: (a["action"].lower(), a["id"], a["introduced"])
    )
    return {
        "schema": 1,
        "source": "GitHub Advisory Database via OSV (ecosystem: GitHub Actions) and incident reports",
        "generated": datetime.date.today().isoformat(),
        "note": NOTE,
        "exploitation": exploitation(
            {a["cve"] for a in advisories}, current.get("exploitation", {})
        ),
        "advisories": advisories,
    }


def check(snapshot: dict) -> str:
    """Why this snapshot must not ship, or ''."""
    count = len(snapshot["advisories"])
    if count < MIN_ADVISORIES:
        return f"only {count} advisories (expected at least {MIN_ADVISORIES})"
    age = (datetime.date.today() - datetime.date.fromisoformat(snapshot["generated"])).days
    if not any("kev" in facts for facts in snapshot.get("exploitation", {}).values()):
        return "no record of exploited CVEs: the CISA catalog was not read"
    if age > MAX_AGE_DAYS:
        return f"snapshot is {age} days old (limit {MAX_AGE_DAYS})"
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only verify size and age")
    parser.add_argument("--from-file", type=Path, help="use a downloaded OSV export")
    args = parser.parse_args()
    current = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if not args.check:
        if args.from_file:
            raw = args.from_file.read_bytes()
        else:
            with urllib.request.urlopen(OSV_EXPORT, timeout=60) as response:  # noqa: S310
                raw = response.read()
        current = build(raw, current)
        SNAPSHOT.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8", newline="\n")
    problem = check(current)
    print(problem or f"{len(current['advisories'])} advisory records, {current['generated']}")
    return 1 if problem else 0


if __name__ == "__main__":
    sys.exit(main())

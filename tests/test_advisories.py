"""Known-vulnerable-action check, the advisory data layer, and the offline
`pipeward update` plumbing (no network in any test)."""

from __future__ import annotations

import json
import re

import pytest
from conftest import kinds, scan_tree

from pipeward.core.advisories import (
    Advisory,
    _in_range,
    _parse_version,
    load_advisories,
    load_malicious_commits,
    match,
)

_WF = ".github/workflows/ci.yml"


def _wf(uses: str) -> dict[str, str]:
    return {
        _WF: (
            "on: push\npermissions: {}\n"
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n      - uses: {uses}\n"
        )
    }


# -- version maths ---------------------------------------------------------


def test_parse_version_handles_tags_and_padding():
    assert _parse_version("v46.0.1") == (46, 0, 1)
    assert _parse_version("46") == (46,)
    assert _parse_version("1.2.3-rc1") == (1, 2, 3)  # pre-release suffix dropped
    assert _parse_version("abc123") is None  # a SHA is not a version


def test_in_range_is_half_open():
    assert _in_range("45.0.0", "0", "46.0.1") is True
    assert _in_range("46.0.1", "0", "46.0.1") is False  # fixed is exclusive
    assert _in_range("46.1.0", "0", "46.0.1") is False
    assert _in_range("1.0.0", "2.0.0", "3.0.0") is False  # below introduced


# -- matching --------------------------------------------------------------


def _adv(**kw) -> tuple[Advisory, ...]:
    base = dict(
        action="tj-actions/changed-files",
        id="GHSA-x",
        cve="CVE-1",
        severity="critical",
        introduced="0",
        fixed="46.0.1",
        tags_poisoned=True,
        summary="s",
        url="u",
    )
    base.update(kw)
    return (Advisory(**base),)  # type: ignore[arg-type]


def test_vulnerable_tag_matches_and_fixed_tag_does_not():
    advs = _adv()
    assert match("tj-actions/changed-files", "v44", advs).reason == "version-in-range"
    assert match("tj-actions/changed-files", "46.0.1", advs) is None
    assert match("other/action", "v44", advs) is None


def test_moving_tag_on_poisoned_action_is_flagged_but_sha_is_not():
    advs = _adv()  # fixed=46.0.1; a named moving tag falls outside the version range
    assert match("tj-actions/changed-files", "main", advs).reason == "moving-tag-poisoned"
    # a specific commit SHA the user chose is trusted even for a poisoned action
    sha = "a" * 40
    assert match("tj-actions/changed-files", sha, advs) is None


def test_name_match_is_case_insensitive():
    assert match("TJ-Actions/Changed-Files", "v44", _adv()) is not None


# -- packaged snapshot -----------------------------------------------------


def test_packaged_snapshot_loads_known_incidents():
    advs = load_advisories()
    names = {a.action for a in advs}
    assert "tj-actions/changed-files" in names
    assert all(a.url.startswith("https://") for a in advs)


def test_packaged_snapshot_is_a_full_list():
    advs = load_advisories()
    assert len(advs) >= 50
    assert {"aquasecurity/trivy-action", "github/codeql-action"} <= {a.action for a in advs}


@pytest.mark.parametrize(
    ("uses", "flagged"),
    [
        ("aquasecurity/trivy-action@0.34.2", True),  # hijacked in March 2026
        ("aquasecurity/trivy-action@0.35.0", False),
        ("actions/download-artifact@v4.1.2", True),
        ("actions/download-artifact@v4", False),  # v4 moved on to the fixed release
        ("github/codeql-action/init@v2", True),  # every 2.x release is affected
        ("github/codeql-action/init@v3", False),
        ("dawidd6/action-download-artifact@v5", True),  # fixed in 6
        ("dawidd6/action-download-artifact@v6", False),
        ("step-security/harden-runner@" + "a" * 40 + " # v2.9.0", True),
        ("step-security/harden-runner@" + "a" * 40 + " # v2.99.0", False),
        ("step-security/harden-runner@" + "a" * 40, False),
        ("reviewdog/action-setup@v1", True),
    ],
)
def test_packaged_snapshot_verdicts(tmp_path, uses, flagged):
    report = scan_tree(tmp_path, _wf(uses))
    assert ("known-vulnerable-action" in kinds(report)) is flagged


def test_last_affected_without_a_fix():
    assert _in_range("3.0.0", "0", "", "3.0.0") is True
    assert _in_range("3.0.1", "0", "", "3.0.0") is False


def test_several_advisories_give_one_finding_with_the_newest_fix(tmp_path):
    report = scan_tree(tmp_path, _wf("step-security/harden-runner@v2.9.0"))
    hits = [f for f in report.findings if f.kind == "known-vulnerable-action"]
    assert len(hits) == 1
    assert "Also affected by" in hits[0].message
    assert "@2.16.0 or later" in hits[0].remediation


# -- the rule in a scan ----------------------------------------------------


def test_scan_flags_a_known_vulnerable_action(tmp_path):
    report = scan_tree(tmp_path, _wf("tj-actions/changed-files@v44"))
    hits = [f for f in report.findings if f.kind == "known-vulnerable-action"]
    assert len(hits) == 1
    assert "CVE-2025-30066" in hits[0].message
    assert hits[0].base_severity.name == "CRITICAL"


def test_scan_does_not_flag_a_fixed_version(tmp_path):
    report = scan_tree(tmp_path, _wf("tj-actions/changed-files@v46.0.1"))
    assert "known-vulnerable-action" not in kinds(report)


def test_disabling_the_check_silences_it(tmp_path):
    report = scan_tree(
        tmp_path,
        _wf("tj-actions/changed-files@v44"),
        disabled=frozenset({"known-vulnerable-action"}),
    )
    assert "known-vulnerable-action" not in kinds(report)


def test_custom_advisory_db_path_overrides_packaged(tmp_path):
    db = tmp_path / "db.json"
    db.write_text(
        json.dumps(
            {
                "advisories": [
                    {
                        "action": "acme/widget",
                        "id": "GHSA-z",
                        "severity": "high",
                        "introduced": "0",
                        "fixed": "2.0.0",
                        "summary": "test",
                        "url": "https://example.com",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    report = scan_tree(tmp_path, _wf("acme/widget@v1.0.0"), advisory_db_path=str(db))
    assert "known-vulnerable-action" in kinds(report)
    # the packaged incident is not in this custom DB, so it is not flagged
    report2 = scan_tree(tmp_path, _wf("tj-actions/changed-files@v44"), advisory_db_path=str(db))
    assert "known-vulnerable-action" not in kinds(report2)


# -- update plumbing (offline) ---------------------------------------------


def test_update_distils_a_github_advisory_record():
    from pipeward.update import _distil

    advisory = {
        "ghsa_id": "GHSA-abcd",
        "cve_id": "CVE-2030-1",
        "severity": "high",
        "summary": "bad action",
        "html_url": "https://github.com/advisories/GHSA-abcd",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "actions", "name": "evil/action"},
                "first_patched_version": {"identifier": "2.3.4"},
            },
            {"package": {"ecosystem": "npm", "name": "left-pad"}},  # ignored
        ],
    }
    records = _distil(advisory)
    assert len(records) == 1
    assert records[0]["action"] == "evil/action" and records[0]["fixed"] == "2.3.4"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (">= 4.0.0, < 4.1.3", ("4.0.0", "4.1.3", "")),
        ("<= 5", ("0", "", "5")),
        ("= 1.2.0", ("1.2.0", "", "1.2.0")),
        ("", ("0", "", "")),
    ],
)
def test_update_reads_the_affected_range(text, expected):
    from pipeward.update import _bounds

    assert _bounds({"vulnerable_version_range": text}) == expected


def test_update_keeps_the_curated_incident_record(tmp_path, monkeypatch):
    import pipeward.update as upd

    monkeypatch.setattr(upd, "_fetch_json", _offline)

    page = [
        {
            "ghsa_id": "GHSA-mrrh-fwg8-r2c3",
            "severity": "high",
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "actions", "name": "tj-actions/changed-files"},
                    "vulnerable_version_range": "<= 45.0.7",
                    "first_patched_version": "46.0.1",
                }
            ],
        }
    ]
    monkeypatch.setattr(upd, "_fetch_page", lambda url: (page, None))
    out = tmp_path / "snap.json"
    upd.fetch_action_advisories(out)
    loaded = load_advisories.__wrapped__(str(out))
    records = [a for a in loaded if a.id == "GHSA-mrrh-fwg8-r2c3"]
    assert len(records) == 1 and records[0].tags_poisoned


def test_a_commit_of_digits_only_is_not_a_version():
    assert not match("anthropics/claude-code-action", "0" * 40, load_advisories())


def _offline(url):
    raise OSError("no network in tests")


def test_update_adds_what_is_known_about_real_attacks(monkeypatch):
    import pipeward.update as upd

    asked = []

    def fake(url):
        asked.append(url)
        if url.startswith("https://www.cisa.gov/"):
            return {"vulnerabilities": [{"cveID": "CVE-2025-30066", "dateAdded": "2025-03-18"}]}
        return {"data": [{"cve": "CVE-2025-30066", "epss": "0.775680000", "date": "x"}]}

    monkeypatch.setattr(upd, "_fetch_json", fake)
    cves = {"CVE-2025-30066", "CVE-2099-0001", "", "not a cve&x=1"}
    facts = upd.exploitation(cves, {"CVE-2099-0001": {"kev": "2020-01-01"}})
    # An entry that CISA no longer lists is dropped; text that is not a CVE is never sent.
    assert facts == {"CVE-2025-30066": {"kev": "2025-03-18", "epss": 0.776}}
    assert all(u.startswith("https://") and "not" not in u for u in asked)
    # When a source is down, the packaged values stay.
    monkeypatch.setattr(upd, "_fetch_json", _offline)
    old = {"CVE-2025-30066": {"kev": "2025-03-18", "epss": 0.5}}
    assert upd.exploitation(cves, old) == old


def test_packaged_snapshot_knows_the_exploited_incidents():
    listed = {a.cve for a in load_advisories() if a.exploited}
    assert {"CVE-2025-30066", "CVE-2025-30154", "CVE-2026-33634"} <= listed
    assert all(0 <= a.epss <= 1 for a in load_advisories())


def test_an_exploited_advisory_is_critical_and_says_so(tmp_path):
    db = tmp_path / "db.json"
    record = {"action": "a/b", "id": "GHSA-x", "cve": "CVE-2025-1", "severity": "low"}
    other = {**record, "id": "GHSA-y", "cve": "CVE-2025-2", "severity": "high"}
    db.write_text(
        json.dumps(
            {
                "exploitation": {"CVE-2025-1": {"kev": "2025-03-18", "epss": 0.42}},
                "advisories": [{**record, "fixed": "2"}, {**other, "fixed": "2"}],
            }
        ),
        encoding="utf-8",
    )
    report = scan_tree(tmp_path / "r", _wf("a/b@v1.0.0"), advisory_db_path=str(db))
    (f,) = [x for x in report.findings if x.kind == "known-vulnerable-action"]
    assert f.base_severity.name == "CRITICAL"
    assert "CVE-2025-1" in f.message
    assert "exploited in the wild since 2025-03-18" in f.message
    assert "EPSS gives it a 42% chance" in f.message
    assert f.message.endswith("Also affected by CVE-2025-2.")


@pytest.mark.parametrize("junk", [[], {"CVE-2025-1": 3}, {"CVE-2025-1": {"epss": "high"}}])
def test_malformed_exploitation_data_does_not_break_a_scan(tmp_path, junk):
    db = tmp_path / "db.json"
    record = {"action": "a/b", "id": "GHSA-x", "cve": "CVE-2025-1", "fixed": "2"}
    db.write_text(json.dumps({"exploitation": junk, "advisories": [record]}), encoding="utf-8")
    report = scan_tree(tmp_path / "r", _wf("a/b@v1.0.0"), advisory_db_path=str(db))
    assert "known-vulnerable-action" in kinds(report)


def test_update_writes_a_snapshot_that_loads(tmp_path, monkeypatch):
    import pipeward.update as upd

    monkeypatch.setattr(upd, "_fetch_json", _offline)

    def fake_fetch(url):
        return (
            [
                {
                    "ghsa_id": "GHSA-new",
                    "cve_id": "",
                    "severity": "moderate",
                    "summary": "x",
                    "html_url": "https://github.com/advisories/GHSA-new",
                    "vulnerabilities": [
                        {
                            "package": {"ecosystem": "actions", "name": "foo/bar"},
                            "first_patched_version": {"identifier": "1.0.1"},
                        }
                    ],
                }
            ],
            None,
        )

    monkeypatch.setattr(upd, "_fetch_page", fake_fetch)
    out = tmp_path / "snap.json"
    count = upd.fetch_action_advisories(out)
    assert count >= 1 and out.exists()
    loaded = load_advisories.__wrapped__(str(out))  # bypass the lru_cache
    names = {a.action for a in loaded}
    assert "foo/bar" in names
    assert "tj-actions/changed-files" in names  # packaged entries preserved


# -- commits planted by attackers --------------------------------------------

TJ_BAD = "0e58ed8671d6b60d0890c21b07f8835ace038e67"
COOL = "actions-cool/issues-helper@"


def _advisory_findings(tmp_path, uses):
    report = scan_tree(tmp_path, _wf(uses))
    return report, [f for f in report.findings if f.kind == "known-vulnerable-action"]


@pytest.mark.parametrize("comment", ["", " # v45", " # v45.0.7", " # v46.0.1", " # reviewed"])
def test_a_pin_to_the_malicious_commit_is_critical_whatever_the_comment_says(tmp_path, comment):
    report, (hit,) = _advisory_findings(tmp_path, f"tj-actions/changed-files@{TJ_BAD}{comment}")
    assert hit.priority.name == "P0"
    assert "malicious commit" in hit.message and "CVE-2025-30066" in hit.message
    assert report.score is not None and report.score < 60


def test_the_malicious_commit_is_found_under_a_fork_and_in_capitals(tmp_path):
    _, hits = _advisory_findings(tmp_path, f"someone/changed-files@{TJ_BAD.upper()}")
    assert len(hits) == 1


def test_a_custom_advisory_file_does_not_switch_the_commit_list_off(tmp_path):
    db = tmp_path / "empty.json"
    db.write_text('{"advisories": []}', encoding="utf-8")
    report = scan_tree(
        tmp_path / "repo", _wf(f"tj-actions/changed-files@{TJ_BAD}"), advisory_db_path=str(db)
    )
    assert "known-vulnerable-action" in kinds(report)


def test_malicious_commit_list_is_well_formed():
    commits = load_malicious_commits()
    assert len(commits) >= 190
    assert all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in commits)
    assert all(i.url.startswith("https://") for i in commits.values())
    # Commits that the maintainers or the reports name as clean.
    assert not commits.keys() & {
        "57a97c7e7821a5776cebc9bb87c984fa69cba8f1",
        "13c6ed2797df7d85749864e2cbcf09c893f43b23",
        "3f401fe1d58fe77e10d665ab713057375e39b887",
    }


@pytest.mark.parametrize(
    ("uses", "flagged"),
    [
        ("tj-actions/changed-files@" + "a" * 40 + " # v45", True),
        ("tj-actions/changed-files@" + "a" * 40 + " # tag=v45.0", True),
        ("tj-actions/changed-files@" + "a" * 40 + " # 45", True),
        ("tj-actions/changed-files@" + "a" * 40 + " # v45.0.7.", True),
        ("tj-actions/changed-files@" + "a" * 40 + " # v46", False),  # 46.0.1 has the fix
        ("tj-actions/changed-files@" + "a" * 40 + " # checked in 2024, see 12", False),
        ("actions/download-artifact@" + "a" * 40 + " # v4", False),
        ("github/codeql-action/init@" + "a" * 40 + " # v2", True),
        # Only this action's tags were moved: an older commit is what the reports recommend.
        (COOL + "v3", True),
        (COOL + "v3.6.0", True),
        (COOL + "a" * 40 + " # v3.6.0", False),
        (COOL + "e0585c10366288eeec3117d65ed24240ccbf1f47 # v3.6.0", True),
    ],
)
def test_short_comments_and_moved_tags(tmp_path, uses, flagged):
    assert bool(_advisory_findings(tmp_path, uses)[1]) is flagged

"""Known-vulnerable-action check, the advisory data layer, and the offline
`pipeward update` plumbing (no network in any test)."""

from __future__ import annotations

import json

import pytest
from conftest import kinds, scan_tree

from pipeward.core.advisories import (
    Advisory,
    _in_range,
    _parse_version,
    load_advisories,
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


def test_update_writes_a_snapshot_that_loads(tmp_path, monkeypatch):
    import pipeward.update as upd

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

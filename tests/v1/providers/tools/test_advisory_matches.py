"""The scanners' advisory matches read off their own outputs: copied, never inferred, and a
candidate with no installed version is a lead (CVSS plan step 3)."""

from __future__ import annotations

import pytest

from traust_core.v1.errors import ValidationError
from traust_core.v1.models.dependencies import MatchScanner
from traust_core.v1.models.vocabulary import Ecosystem
from traust_core.v1.providers.tools.advisory_matches import (
    from_govulncheck,
    from_grype,
    from_osv,
    read_matches,
)


def test_osv_locked_and_sbom_versions_are_matches_floors_and_resolutions_are_leads() -> None:
    doc = {
        "candidates": [
            {
                "osv_id": "GHSA-a",
                "ecosystem": "npm",
                "package": "lodash",
                "found_version": "4.17.20",
                "version_basis": "locked",
            },
            {
                "osv_id": "GO-2023-1",
                "ecosystem": "Go",
                "package": "golang.org/x/net",
                "found_version": "v0.17.0",
                "version_basis": "sbom",
            },
            {
                "osv_id": "PYSEC-1",
                "ecosystem": "PyPI",
                "package": "requests",
                "found_version": "2.0",
                "version_basis": "manifest-floor",
            },
            {
                "osv_id": "GHSA-b",
                "ecosystem": "npm",
                "package": "minimist",
                "found_version": "1.2.0",
                "version_basis": "resolved",
            },
            {"osv_id": "GHSA-c", "ecosystem": "npm", "package": "qs", "found_version": "6.0"},
            {
                "osv_id": "RHSA-2026:0001",
                "ecosystem": "npm",
                "package": "x",
                "found_version": "1.0",
                "version_basis": "locked",
            },
        ]
    }
    matches, leads = from_osv(doc)
    assert [(m.advisory, m.ecosystem, m.module, m.installed_version) for m in matches] == [
        ("GHSA-a", Ecosystem.NPM, "lodash", "4.17.20"),
        ("GO-2023-1", Ecosystem.GO, "golang.org/x/net", "v0.17.0"),
    ]
    assert {m.scanner for m in matches} == {MatchScanner.OSV}
    # a missing basis is not an installed version: a lead, never a guess
    assert [(lead.advisory, lead.version_basis) for lead in leads] == [
        ("PYSEC-1", "manifest-floor"),
        ("GHSA-b", "resolved"),
        ("GHSA-c", "unknown"),
        ("RHSA-2026:0001", "advisory-id-unmodelled"),
    ]


def test_grype_matches_take_the_package_from_the_purl() -> None:
    doc = {
        "matches": [
            {
                "vulnerability": {"id": "GHSA-x"},
                "artifact": {
                    "name": "net",
                    "version": "v0.17.0",
                    "purl": "pkg:golang/golang.org/x/net@v0.17.0",
                },
            },
            {
                "vulnerability": {"id": "CVE-2026-0007"},
                "artifact": {
                    "name": "openssl",
                    "version": "3.0.7-27.el9",
                    "purl": "pkg:rpm/redhat/openssl@3.0.7-27.el9?arch=x86_64",
                },
            },
            {"vulnerability": {"id": "CVE-2026-1"}, "artifact": {"name": "nopurl"}},
            {"vulnerability": {"id": "CVE-2026-2"}, "artifact": {"purl": "pkg:generic/thing@1.0"}},
        ]
    }
    matches, leads = from_grype(doc)
    assert [(m.advisory, m.ecosystem, m.module, m.installed_version) for m in matches] == [
        ("GHSA-x", Ecosystem.GO, "golang.org/x/net", "v0.17.0"),
        ("CVE-2026-0007", Ecosystem.RPM, "openssl", "3.0.7-27.el9"),
    ]
    assert {m.scanner for m in matches} == {MatchScanner.GRYPE}
    # an unreadable package is recorded as a lead, never dropped or guessed (D7)
    assert [(lead.advisory, lead.version_basis) for lead in leads] == [
        ("CVE-2026-1", "package-unidentified"),
        ("CVE-2026-2", "package-unidentified"),
    ]


def test_govulncheck_candidates_name_the_vulnerable_module() -> None:
    doc = {
        "candidates": [
            {
                "osv_id": "GO-2024-1",
                "module": "golang.org/x/net",
                "found_version": "v0.17.0",
                "reachability": "symbol",
            },
            {"osv_id": "GO-2024-2", "module": "stdlib", "found_version": "v1.21.0"},
            {"osv_id": "GO-2024-3", "module": "", "found_version": "v1"},
        ]
    }
    matches = from_govulncheck(doc)
    assert [(m.advisory, m.module, m.installed_version) for m in matches] == [
        ("GO-2024-1", "golang.org/x/net", "v0.17.0"),
        ("GO-2024-2", "stdlib", "v1.21.0"),
    ]
    assert {m.ecosystem for m in matches} == {Ecosystem.GO}


def test_read_matches_joins_every_given_output_and_refuses_a_malformed_one() -> None:
    osv = {
        "candidates": [
            {
                "osv_id": "GHSA-a",
                "ecosystem": "npm",
                "package": "lodash",
                "found_version": "4.17.20",
                "version_basis": "locked",
            }
        ]
    }
    grype = {
        "matches": [
            {"vulnerability": {"id": "GHSA-a"}, "artifact": {"purl": "pkg:npm/lodash@4.17.20"}}
        ]
    }
    matches, leads = read_matches(osv=osv, grype=grype)
    assert [m.scanner for m in matches] == [MatchScanner.OSV, MatchScanner.GRYPE]
    assert leads == []
    with pytest.raises(ValidationError, match="not a list"):
        read_matches(grype={"matches": {"oops": 1}})

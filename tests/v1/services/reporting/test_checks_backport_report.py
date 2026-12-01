"""The backport-report family: its file name picks the contract, the schema gates the shape,
and the cross-checks hold the arithmetic and references JSON Schema cannot express."""

from __future__ import annotations

import copy
from collections.abc import Callable
from pathlib import Path, PurePath
from typing import Any

import pytest

from tests.v1.services.reporting.documents import Doc, write
from traust_core.v1.providers.report_files import ReportFiles
from traust_core.v1.services.reporting import ReportingService, ReportValidation
from traust_core.v1.services.reporting.checks import cross_validate_backport_report, detect_schema

REPO = "https://forge.example.invalid/example/widget"
FORK = "https://forge.example.invalid/example-private/widget"
LANDED = "0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c"


def valid_backport_report() -> Doc:
    return {
        "title": "Backport report - CWE-476 nil dereference in a stats handler",
        "metadata": {"date": "2026-01-15", "harness_version": "0.1.0", "repository": REPO},
        "source_fix": {
            "commit": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
            "branch": "main",
            "fork_url": FORK,
            "finding_refs": ["FIND-001"],
            "cwes": ["CWE-476"],
        },
        "target_branches": [
            {
                "branch": "release-1.33",
                "status": "succeeded",
                "has_patch": True,
                "patch_sha256": "5f0c1d2e3a4b5c6d7e8f90112233445566778899aabbccddeeff001122334455",
                "backport_commit": LANDED,
            },
            {"branch": "release-1.32", "status": "failed", "stop_reason": "pipeline_stop"},
            {"branch": "release-1.30", "status": "skipped"},
        ],
        "summary": {"total": 3, "succeeded": 1, "failed": 1, "skipped": 1},
        "verification_hint": {
            "repository": REPO,
            "branches": [{"target_branch": "release-1.33", "backport_commit": LANDED}],
        },
    }


def _checked(change: Callable[[Doc], Any] | None = None) -> ReportValidation:
    document = copy.deepcopy(valid_backport_report())
    if change is not None:
        change(document)
    result = ReportValidation(file_path="widget-backport-report.json")
    cross_validate_backport_report(document, result)
    return result


def test_the_file_name_picks_the_backport_report_contract() -> None:
    assert detect_schema(PurePath("widget-backport-report.json"), "{}", ReportFiles()) == (
        "backport-report"
    )


def test_a_valid_backport_report_passes_through_the_reporting_door(
    reporting: ReportingService, tmp_path: Path
) -> None:
    assert _checked().errors == []
    path = write(tmp_path, "widget-backport-report.json", valid_backport_report())
    [validation] = reporting.validate_reports(path)
    assert (validation.errors, validation.warnings) == ([], [])


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (
            lambda d: d["target_branches"].append(
                {"branch": "release-1.30", "status": "failed", "stop_reason": "pipeline_stop"}
            ),
            "repeats a branch: release-1.30",
        ),
        (lambda d: d["summary"].__setitem__("succeeded", 2), "summary.succeeded is 2"),
        (lambda d: d["summary"].pop("skipped"), "summary.skipped is 0"),
        (
            lambda d: d["verification_hint"]["branches"].append(
                {"target_branch": "release-1.32", "backport_commit": LANDED}
            ),
            "did not succeed: release-1.32",
        ),
        (
            lambda d: d["verification_hint"]["branches"][0].__setitem__(
                "backport_commit", "f" * 40
            ),
            "backport_commit for release-1.33 is not the landed backport",
        ),
    ],
    ids=[
        "repeated branch",
        "summary drift",
        "missing skipped count",
        "unlanded hint",
        "hint commit drift",
    ],
)
def test_the_cross_checks_refuse_what_the_schema_cannot(
    change: Callable[[Doc], Any], expected: str
) -> None:
    assert any(expected in e for e in _checked(change).errors)


@pytest.mark.parametrize("repository", [REPO, FORK])
def test_the_hint_may_point_at_the_repository_or_its_fork(repository: str) -> None:
    assert (
        _checked(lambda d: d["verification_hint"].__setitem__("repository", repository)).errors
        == []
    )


def test_a_foreign_hint_repository_is_refused_without_echoing_it() -> None:
    secret = "https://user:token@forge.example.invalid/elsewhere/widget"
    errors = _checked(lambda d: d["verification_hint"].__setitem__("repository", secret)).errors
    assert errors == [
        "verification_hint.repository must be metadata.repository or source_fix.fork_url"
    ]
    assert all("token" not in e for e in errors)


def test_a_backport_report_skips_the_audit_report_checks(
    reporting: ReportingService, tmp_path: Path
) -> None:
    # no findings, no review surfaces: an audit report's checks would refuse it
    path = write(tmp_path, "widget-backport-report.json", valid_backport_report())
    assert reporting.validate_reports(path, strict=True)[0].passed

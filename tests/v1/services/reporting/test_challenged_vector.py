from __future__ import annotations

from typing import Any

import pytest

from traust_core.v1.errors import ValidationError
from traust_core.v1.services.reporting import ReportingService

HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5 high
RAISED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"  # 9.1 critical
LOWERED = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N"  # 4.9 medium
CITE = {"kind": "citation", "citation": "entry.c:40"}
STEP = {"kind": "validation_step", "step_id": "step-001"}
REPRO = {"kind": "fuzz_reproducer", "crasher": "c1", "sha256": "a" * 64}
ROW = {
    "kind": "impact_row",
    "impact_artifact": "6f1c2b8e-3d4a-4b5c-9d6e-7f8091a2b3c4",
    "module": "example.test/lib",
    "installed_version": "1.2.3",
}


@pytest.fixture
def door() -> ReportingService:
    return ReportingService(lints=(), sarif_tool_uri=None)


def changed(metric: str, value: str, *evidence: dict) -> dict[str, Any]:
    return {
        "metric": metric,
        "value": value,
        "rationale": "tied to the cited evidence under FIRST's definition",
        "evidence": list(evidence),
    }


def test_triage_builds_a_corrected_base_vector_in_first_order_with_no_score(door) -> None:
    block = door.challenged_vector("triage", HIGH, False, [changed("I", "H", CITE)])
    assert block == {"vector": RAISED, "metrics": [changed("I", "H", CITE)]}
    assert not {"score", "severity", "band"} & set(block)


def test_an_advisory_finding_changes_environmental_metrics_over_the_published_base(door) -> None:
    block = door.challenged_vector("triage", HIGH, True, [changed("MPR", "H", ROW)])
    assert block["vector"] == HIGH + "/MPR:H"
    with pytest.raises(ValidationError, match="published Base vector stands"):
        door.challenged_vector("triage", HIGH, True, [changed("PR", "H", CITE)])
    with pytest.raises(ValidationError, match="Base metrics only"):
        door.challenged_vector("triage", HIGH, False, [changed("MPR", "H", CITE)])


@pytest.mark.parametrize(
    ("producer", "evidence"),
    [
        ("triage", STEP),  # a validation step is validation's
        ("triage", REPRO),  # a reproducer is fuzzing's
        ("validation", CITE),  # validation records against no checkout to verify a citation in
        ("validation", ROW),
        ("fuzz", CITE),
        ("fuzz", STEP),
        ("triage", {"kind": "kev"}),  # KEV, EPSS, counts and threat-model matches never are
        ("triage", {"kind": "threat_model"}),
    ],
)
def test_each_producer_cites_only_its_own_evidence(door, producer: str, evidence: dict) -> None:
    with pytest.raises(ValidationError):
        door.challenged_vector(producer, HIGH, False, [changed("PR", "H", evidence)])


@pytest.mark.parametrize(
    ("current", "metrics", "why"),
    [
        (None, [changed("PR", "H", CITE)], "no CVSS vector to challenge"),
        (HIGH, [], "nothing to propose"),
        (HIGH, [changed("PR", "H")], "evidence"),  # an uncited metric
        (HIGH, [changed("PR", "N", CITE)], "changes nothing"),
        (HIGH, [changed("PR", "Q", CITE)], "can't score"),
        (HIGH, [{**changed("PR", "H", CITE), "score": 4.9}], "score"),  # never a stated score
        (HIGH, [changed("PR", "H", {**ROW, "impact_artifact": "impact/row.json"})], "impact"),
        (
            HIGH,
            [changed("PR", "H", {**ROW, "impact_artifact": ROW["impact_artifact"] + "\n"})],
            "impact",
        ),
    ],
)
def test_a_proposal_core_would_refuse_is_never_built(door, current, metrics, why: str) -> None:
    with pytest.raises(ValidationError, match=why):
        door.challenged_vector("triage", current, False, metrics)


def test_a_crash_cites_its_own_reproducer_only(door) -> None:
    built = door.challenged_vector("fuzz", HIGH, False, [changed("A", "H", REPRO)])
    assert built["vector"].endswith("/A:H")
    other = {**REPRO, "crasher": "c2"}
    with pytest.raises(ValidationError, match="one crasher"):
        two = [changed("A", "H", REPRO), changed("I", "L", other)]
        door.challenged_vector("fuzz", HIGH, False, two)

"""The rollup tally counts not_affected apart from false_positive: both close a finding (state
false_positive) but only one says the claim was wrong (contracts: findings-rollup tally)."""

from __future__ import annotations

from uuid import uuid4

from traust_core.v1.models.findings import FindingState
from traust_core.v1.services.findings.census import FindingCensusRow
from traust_core.v1.services.insight import _Counting


def _row(state: FindingState, *, not_affected: bool = False) -> FindingCensusRow:
    return FindingCensusRow(
        finding_id=uuid4(),
        repository_id=uuid4(),
        state=state,
        severity=None,
        category=None,
        decided=state is not FindingState.OPEN,
        proven=False,
        unverified=False,
        title="a finding",
        cvss_score=None,
        sla_due=None,
        not_affected=not_affected,
    )


def test_not_affected_is_closed_but_not_counted_as_a_false_positive() -> None:
    counting = _Counting()
    for row in (
        _row(FindingState.FALSE_POSITIVE),
        _row(FindingState.FALSE_POSITIVE, not_affected=True),
        _row(FindingState.FALSE_POSITIVE, not_affected=True),
        _row(FindingState.OPEN),
    ):
        counting.add(row)
    tally = counting.tally()
    assert (tally.false_positive, tally.not_affected) == (1, 2)
    assert tally.tracked == 1  # neither refutation is tracked exposure
    assert tally.model_dump(mode="json")["not_affected"] == 2

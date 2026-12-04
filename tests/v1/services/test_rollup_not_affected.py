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


def test_both_refutations_suppress_a_sarif_result_with_their_own_justification() -> None:
    from traust_core.v1.services.insight import _suppressions

    assert _suppressions("not_affected", False) == [
        {
            "kind": "external",
            "status": "accepted",
            "justification": "traust disposition: validity=not_affected",
        }
    ]
    assert _suppressions("false_positive", False)[0]["justification"].endswith(
        "validity=false_positive"
    )
    assert _suppressions("confirmed", False) == []
    assert len(_suppressions(None, True)) == 1


def test_a_countersign_card_names_and_signs_the_refutation_it_shows() -> None:
    from traust_core.v1.services.insight import _decision_form, _if_you_sign

    assert "[ ] not_affected" in _decision_form("not_affected")
    assert "false_positive" not in _decision_form("not_affected")
    assert "validity → not_affected" in _if_you_sign("not_affected")


def test_the_worklist_files_not_affected_with_the_refutations_as_sci_does() -> None:
    from traust_core.v1.models.findings import Disposition, FindingView

    view = FindingView.model_construct(
        finding=None,
        disposition=Disposition.model_construct(validity="not_affected", resolution=None),
    )
    assert view.exposure() == "false_positive"
    assert view.is_not_affected()

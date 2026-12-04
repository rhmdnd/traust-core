from __future__ import annotations

from collections.abc import Collection
from typing import Protocol
from uuid import UUID

from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.findings import DecisionDivergence
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    text_column,
    uuid_column,
)

DECISION_DIVERGENCE = TableSpec(
    TRAUST,
    "decision_divergence",
    lambda: (
        uuid_column("decision_id"),
        text_column("metric"),
        text_column("reason"),
    ),
    append_only=True,
)


class DecisionDivergenceRepository(RecordRepository[DecisionDivergence], Protocol):
    def list_for_decisions(
        self, decision_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[DecisionDivergence]:
        """The metrics these re-applications (D18) no longer carry, and why."""
        ...


class SqlDecisionDivergenceRepository(SqlAppendOnlyRepository[DecisionDivergence]):
    spec = DECISION_DIVERGENCE
    record = DecisionDivergence

    def list_for_decisions(
        self, decision_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[DecisionDivergence]:
        return self._many_in(
            "divergences of decisions",
            self.table.c.decision_id,
            decision_ids,
            read_budget=read_budget,
        )

from __future__ import annotations

from collections.abc import Collection
from typing import Protocol
from uuid import UUID

from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.findings import DroppedMetric
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    text_column,
    uuid_column,
)

DECISION_DROPPED_METRIC = TableSpec(
    TRAUST,
    "decision_dropped_metric",
    lambda: (
        uuid_column("decision_id"),
        text_column("metric"),
        text_column("prior_value"),
        text_column("reason"),
    ),
    append_only=True,
)


class DecisionDroppedMetricRepository(RecordRepository[DroppedMetric], Protocol):
    def list_for_decisions(
        self, decision_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[DroppedMetric]:
        """The environmental metrics re-applications dropped (D18), for these decisions."""
        ...


class SqlDecisionDroppedMetricRepository(SqlAppendOnlyRepository[DroppedMetric]):
    spec = DECISION_DROPPED_METRIC
    record = DroppedMetric

    def list_for_decisions(
        self, decision_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[DroppedMetric]:
        return self._many_in(
            "dropped metrics of decisions",
            self.table.c.decision_id,
            decision_ids,
            read_budget=read_budget,
        )

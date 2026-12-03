from __future__ import annotations

from collections.abc import Collection
from typing import Protocol
from uuid import UUID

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
    def list_for_decisions(self, decision_ids: Collection[UUID]) -> list[DroppedMetric]:
        """The environmental metrics re-applications dropped (D18), for these decisions."""
        ...


class SqlDecisionDroppedMetricRepository(SqlAppendOnlyRepository[DroppedMetric]):
    spec = DECISION_DROPPED_METRIC
    record = DroppedMetric

    def list_for_decisions(self, decision_ids: Collection[UUID]) -> list[DroppedMetric]:
        if not decision_ids:
            return []
        c = self.table.c
        return self._many(
            f"dropped metrics of {len(decision_ids)} decisions",
            c.decision_id.in_(list(decision_ids)),
        )

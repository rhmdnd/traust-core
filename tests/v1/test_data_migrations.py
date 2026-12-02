"""The data channel's validity backfill on a store written before core stamped
current_validity."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

import pytest

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed
from traust_core.v1 import data_migrations
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

HUMAN = "human:analyst@example.com"
ENTRY = "0003_finding_current_validity_backfill"


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_existing_store_gets_every_findings_validity_from_the_fold(
    backend: str, tmp_path: Path
) -> None:
    with contract_db(backend, tmp_path) as engine:
        finding_table = "finding" if engine.dialect.name == "sqlite" else "traust.finding"
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            repository = seed.repository(url="https://github.com/example/backfill-validity")
            refuted, not_affected, undecided = (seed.finding(repository) for _ in range(3))
            seed.decision(refuted, validity="false_positive", actor=HUMAN)
            seed.decision(not_affected, validity="not_affected", actor=HUMAN)
            uow.commit()
        with engine.begin() as conn:  # the store as 0006 leaves it: rows unstamped, entry pending
            conn.exec_driver_sql(f"UPDATE {finding_table} SET current_validity = NULL")
            conn.exec_driver_sql(f"DELETE FROM core_upgrade WHERE name = '{ENTRY}'")

        assert [entry.name for entry in data_migrations.pending(engine)] == [ENTRY]
        applied = data_migrations.run(engine, cvss=None)

        assert [entry.name for entry in applied] == [ENTRY]
        assert data_migrations.pending(engine) == []
        with engine.connect() as conn:
            rows = conn.exec_driver_sql(
                f"SELECT id, current_state, current_validity FROM {finding_table}"
            ).fetchall()
        assert {UUID(str(row[0])): (row[1], row[2]) for row in rows} == {
            refuted.id: ("false_positive", "false_positive"),
            not_affected.id: ("false_positive", "not_affected"),
            undecided.id: ("open", None),
        }

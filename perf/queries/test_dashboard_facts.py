"""The dashboard facts, one statement per card: the probe the dashboard service's
budget rests on. Every fact is the finding's current answer, stamped by core's write
doors from the fold and read as stored."""

from __future__ import annotations

import time

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import Engine

from perf.seed import REPOSITORIES
from traust_core.v1.models.dashboard import Subject
from traust_core.v1.repositories.traust.findings.dashboard_facts import _facts_sql

# seconds, whole rig (350k findings): a regression bound, not the budget
BUDGET_SECONDS = 2.0
GRANT = 366

FACTS = sa.text(
    """
    WITH facts AS (
      SELECT f.id, f.repository_id,
        f.current_state AS state,
        f.current_severity AS severity,
        f.current_validity AS validity,
        f.category
      FROM traust.finding f)
    """
)


def _timed(conn: sa.Connection, stmt: sa.TextClause, **params: object) -> tuple[float, int]:
    started = time.perf_counter()
    rows = conn.execute(stmt, params).all()
    return time.perf_counter() - started, len(rows)


GRANTED = "repository_id IN (SELECT id FROM traust.repository LIMIT :grant)"
CATEGORY_OF_OPEN = (
    "SELECT coalesce(category, '<none>'), count(*) FROM facts"
    " WHERE state='open' AND {where} GROUP BY 1"
)
QUERIES = (
    (
        "open by severity, whole estate",
        "SELECT severity, count(*) FROM facts WHERE state='open' GROUP BY 1",
    ),
    (
        "open by severity, a 366-repository grant",
        f"SELECT severity, count(*) FROM facts WHERE state='open' AND {GRANTED} GROUP BY 1",
    ),
    ("decided, the grant", f"SELECT count(*) FROM facts WHERE {GRANTED}"),
    (
        "top open critical/high, the grant",
        f"SELECT id FROM facts WHERE state='open' AND severity IN ('critical','high')"
        f" AND {GRANTED} LIMIT 10",
    ),
    ("open by category, the grant", CATEGORY_OF_OPEN.format(where=GRANTED)),
    (
        "false positives by validity, the grant",
        f"SELECT validity, count(*) FROM facts WHERE state='false_positive' AND {GRANTED}"
        " GROUP BY 1",
    ),
)


@pytest.mark.parametrize(("label", "tail"), QUERIES)
def test_the_dashboard_facts_answer_one_statement_per_card(
    engine: Engine, label: str, tail: str
) -> None:
    with engine.connect() as conn:
        seconds, rows = _timed(conn, sa.text(FACTS.text + tail), grant=GRANT)
    print(f"{label}: {seconds:.3f}s, {rows} rows, {REPOSITORIES} repositories")
    assert rows > 0
    assert seconds < BUDGET_SECONDS


def test_the_work_items_subject_answers_one_statement(engine: Engine) -> None:
    facts = _facts_sql(Subject.WORK_ITEMS, products=False)
    with engine.connect() as conn:
        seconds, rows = _timed(
            conn, sa.text(facts + "SELECT status, count(*) FROM facts GROUP BY 1")
        )
        print(f"work items by status, whole estate: {seconds:.3f}s, {rows} statuses")
        assert rows > 0
        assert seconds < BUDGET_SECONDS
        seconds, rows = _timed(
            conn,
            sa.text(facts + f"SELECT status, count(*) FROM facts WHERE {GRANTED} GROUP BY 1"),
            grant=GRANT,
        )
    print(f"work items by status, a {GRANT}-repository grant: {seconds:.3f}s, {rows} statuses")
    assert rows > 0
    assert seconds < BUDGET_SECONDS


def test_the_repositories_subject_answers_a_grant_in_one_statement(engine: Engine) -> None:
    with engine.connect() as conn:
        granted = [
            str(row[0])
            for row in conn.execute(
                sa.text("SELECT id FROM traust.repository LIMIT :grant"), {"grant": GRANT}
            ).all()
        ]
        statement = sa.text(
            _facts_sql(Subject.REPOSITORIES, products=False, scoped=True)
            + "SELECT count(distinct repository_id) FROM facts"
            " WHERE repository_id IN :repository_ids"
        ).bindparams(sa.bindparam("repository_ids", expanding=True))
        seconds, rows = _timed(conn, statement, repository_ids=granted)
    print(f"repositories, a {GRANT}-repository grant: {seconds:.3f}s, {rows} rows")
    assert rows > 0
    assert seconds < BUDGET_SECONDS


def test_the_product_mode_answers_a_small_grant_against_the_estate(engine: Engine) -> None:
    """The service's own product-mode statement: the grant constrains the estate
    association walk before its dedup (SQLite cannot flatten a distinct subquery
    on the right of a left join), so a one-product dashboard of a 366-repository
    grant never builds the whole estate's associations."""
    with engine.connect() as conn:
        granted = [
            str(row[0])
            for row in conn.execute(
                sa.text("SELECT id FROM traust.repository LIMIT :grant"), {"grant": GRANT}
            ).all()
        ]
        statement = sa.text(
            _facts_sql(Subject.FINDINGS, products=True, scoped=True)
            + "SELECT product, count(distinct id) FROM facts"
            " WHERE repository_id IN :repository_ids GROUP BY 1"
        ).bindparams(
            sa.bindparam("estate_repository_ids", expanding=True),
            sa.bindparam("repository_ids", expanding=True),
        )
        seconds, rows = _timed(
            conn, statement, estate_repository_ids=granted, repository_ids=granted
        )
    print(f"product mode, a {GRANT}-repository grant: {seconds:.3f}s, {rows} products")
    assert rows > 0
    assert seconds < BUDGET_SECONDS

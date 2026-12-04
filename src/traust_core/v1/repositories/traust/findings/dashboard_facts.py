"""The dashboard facts read: the measured SQL, every fact a lookup, state
from the stamped fold. Values are bound, identifiers come from the service's
catalog."""

from __future__ import annotations

from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from traust_core.v1.models.dashboard import Subject
from traust_core.v1.models.remediation import STEP

# The estate join: a repository ships in any number of products (release
# components name refs), so a finding fans out to one row per product that
# ships its repository, NULL when none does. The count measures go distinct
# in that mode (the catalog's call), so a shared repository's findings count
# once per product row and once under a multi-product filter. The grant, when
# the query has one, constrains the association walk before the dedup: SQLite
# cannot flatten a distinct subquery on the right of a left join, so an
# unscoped walk would build the whole estate's associations for a
# one-repository dashboard.
_ESTATE_JOIN = """
        LEFT JOIN (
            SELECT DISTINCT rr.repository_id AS repository_id, p.slug AS product
            FROM repository_ref rr
            JOIN component c ON c.repository_ref_id = rr.id
            JOIN "release" rel ON rel.id = c.release_id
            JOIN product p ON p.id = rel.product_id{scope}
        ) estate ON estate.repository_id = f.repository_id
"""
_ESTATE_SCOPE = " WHERE rr.repository_id IN :estate_repository_ids"

# The findings subject's facts: one indexed row per finding, read as stored. State,
# severity, decided and validity are the finding's current answer, stamped by core's write
# doors from the fold; category is its first category label. NULL severity is unrated,
# NULL validity no answer, NULL cvss unscored.
_FINDING_SELECT = """
    SELECT f.id, f.repository_id, f.created_at,
        f.current_state AS state,
        f.current_severity AS severity,
        coalesce(f.category, '<none>') AS category,
        f.current_decided AS decided,
        f.current_validity AS validity,
        f.current_cvss_score AS cvss
"""

# The review_items subject's facts: one row per review item, with its finding's
# repository and current answer (state, severity) - one join, no fold.
_REVIEW_SELECT = """
    SELECT r.id, f.repository_id, r.reason, r.status,
        f.current_state AS state, f.current_severity AS severity
"""

# max() keeps the first maximal reason in judgement order, so equal steps rank by it.
_STEP_CASE = " ".join(
    ("CASE d.reason", *(f"WHEN '{status}' THEN {step}" for status, step in STEP.items()), "END")
)
_REASONS = ", ".join(f"'{status}'" for status in STEP)

_WORK_ITEM_SELECT = """
    SELECT a.id, rr.repository_id, said.reason AS status
"""
_WORK_ITEM_SOURCE = f"""FROM assessment a
    JOIN repository_ref rr ON rr.id = a.repository_ref_id
    JOIN (
        SELECT assessment_id, reason,
            ROW_NUMBER() OVER (
                PARTITION BY assessment_id
                ORDER BY {_STEP_CASE} DESC, occurred_at, created_at, id
            ) AS rn
        FROM decision d
        WHERE d.reason IN ({_REASONS}){{scope}}
    ) said ON said.assessment_id = a.id AND said.rn = 1
    WHERE a.kind = 'remediation'"""
# the grant reaches the ranked decisions: neither engine pushes a predicate through the window
_WORK_ITEM_SCOPE = """ AND d.assessment_id IN (
        SELECT s.id FROM assessment s
        JOIN repository_ref srr ON srr.id = s.repository_ref_id
        WHERE srr.repository_id IN :work_item_repository_ids
    )"""

_REPOSITORY_SELECT = """
    SELECT r.id, r.id AS repository_id
"""

_SELECTS = {
    Subject.FINDINGS: _FINDING_SELECT,
    Subject.REVIEW_ITEMS: _REVIEW_SELECT,
    Subject.WORK_ITEMS: _WORK_ITEM_SELECT,
    Subject.REPOSITORIES: _REPOSITORY_SELECT,
}
_SOURCES = {
    Subject.FINDINGS: "FROM finding f",
    Subject.REVIEW_ITEMS: "FROM review_item r JOIN finding f ON f.id = r.finding_id",
    Subject.WORK_ITEMS: _WORK_ITEM_SOURCE,
    Subject.REPOSITORIES: "FROM repository r",
}


def _facts_sql(subject: Subject, products: bool, scoped: bool = False) -> str:
    """The subject's facts CTE; `products` adds the estate join and a `product`
    column (the shipped product's slug), `scoped` the grant constraint inside
    it (the caller binds the same repository ids)."""
    select = _SELECTS[subject]
    source = _SOURCES[subject]
    if subject is Subject.WORK_ITEMS:
        source = source.format(scope=_WORK_ITEM_SCOPE if scoped else "")
    if products:
        select += ",\n            estate.product AS product"
        source += _ESTATE_JOIN.format(scope=_ESTATE_SCOPE if scoped else "")
    return f"WITH facts AS (\n{select}\n    {source}\n    )\n"


_ROW_CAP = 1000


class SqlDashboardFacts:
    """The measured SQL through the house connection. Table names are the
    contract tables' unprefixed spellings (schema-qualified by the search path
    the unit of work sets); values are bound, identifiers come from the catalog."""

    def __init__(self, connection: Connection) -> None:
        self._connection = connection

    def aggregate(
        self,
        subject: Subject,
        repository_ids: frozenset[UUID] | None,
        columns: list[str],
        aggregates: list[str],
        predicates: list[tuple[str, tuple[str, ...]]],
        order: list[str],
        limit: int,
        products: bool = False,
    ) -> list[tuple[object, ...]]:
        scoped = repository_ids is not None
        facts = _facts_sql(subject, products, scoped)  # require() refused the rest
        selected = [*columns, *aggregates]
        stmt = facts + f"SELECT {', '.join(selected)} FROM facts"
        conditions: list[str] = []
        binds: dict[str, object] = {}
        if scoped:
            conditions.append("repository_id IN :repository_ids")
            binds["repository_ids"] = [str(identifier) for identifier in repository_ids]
            if subject is Subject.WORK_ITEMS:
                binds["work_item_repository_ids"] = list(binds["repository_ids"])
            if products:
                binds["estate_repository_ids"] = list(binds["repository_ids"])
        for index, (column, values) in enumerate(predicates):
            conditions.append(f"{column} IN :w_{index}")
            binds[f"w_{index}"] = list(values)
        if conditions:
            stmt += " WHERE " + " AND ".join(conditions)
        if columns:
            stmt += " GROUP BY " + ", ".join(columns)
        if order:
            stmt += " ORDER BY " + ", ".join(order)
        stmt += f" LIMIT {min(limit, _ROW_CAP)}"
        statement = sa.text(stmt)
        for name in binds:
            statement = statement.bindparams(sa.bindparam(name, expanding=True))
        return [tuple(row) for row in self._connection.execute(statement, binds).all()]

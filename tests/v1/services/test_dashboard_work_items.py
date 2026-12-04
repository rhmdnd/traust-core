from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from uuid import UUID

import pytest
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import T0, Seed
from tests.v1.services.test_dashboards import _service
from traust_core.v1.context import Config, Context
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.dashboard import DashboardQuery, Subject
from traust_core.v1.models.vocabulary import RemediationStatus
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.traust.findings.dashboard_facts import _facts_sql

GRANT = ("svc", "lib")
MINUTES = timedelta(minutes=1)

# (repository, decisions as (reason, minutes after opening), expected status)
ITEMS = (
    *[("svc", ((status.value, 0),), status.value) for status in RemediationStatus],
    ("svc", (("merged", 0), ("candidate", 5)), "merged"),
    ("lib", (("checks_passed", 0), ("checks_failed", 5)), "checks_passed"),
    ("lib", (("checks_failed", 0), ("checks_passed", 5)), "checks_failed"),
    ("lib", (("revalidated_fixed", 0), ("revalidated_still_vulnerable", 5)), "revalidated_fixed"),
    (
        "lib",
        (("revalidated_still_vulnerable", 0), ("revalidated_fixed", 5)),
        "revalidated_still_vulnerable",
    ),
    ("outside", (("candidate", 0),), "candidate"),
    ("outside", (("merged", 0),), "merged"),
)


def _seed(engine: Engine) -> dict[str, UUID]:
    with SqlTraustUnitOfWork(engine) as uow:
        s = Seed(uow)
        repos = {
            name: s.repository(url=f"https://github.com/example-org/{name}")
            for name in (*GRANT, "outside")
        }
        refs = {name: s.repository_ref(repo) for name, repo in repos.items()}
        for repo, decisions, _ in ITEMS:
            opened = s.assessment(refs[repo], kind="remediation", occurred_at=T0)
            for reason, minutes in decisions:
                s.decision(
                    s.finding(repos[repo], title=f"{reason} {minutes}"),
                    assessment_id=opened.id,
                    actor=None,
                    reason=reason,
                    occurred_at=T0 + minutes * MINUTES,
                )
        s.assessment(refs["svc"], kind="remediation", occurred_at=T0)
        uow.commit()
        return {name: repository.id for name, repository in repos.items()}


@pytest.fixture(params=SQL_BACKENDS)
def seeded(
    request: pytest.FixtureRequest, tmp_path: Path
) -> Iterator[tuple[Engine, dict[str, UUID]]]:
    with contract_db(request.param, tmp_path) as engine:
        yield engine, _seed(engine)


def _query(engine: Engine, repository_ids: tuple[UUID, ...], **shape: object) -> dict[tuple, float]:
    query: dict[str, object] = {
        "subject": "work_items",
        "repository_ids": repository_ids,
        "measures": ("work_items",),
    }
    results = _service(engine).query(DashboardQuery(**{**query, **shape}))  # type: ignore[arg-type]
    return {tuple(row.groups.values()): row.measures["work_items"] for row in results.rows}


def _folded(engine: Engine, home: Path, repository_ids: list[UUID]) -> Counter[str]:
    ctx = Context(Config(home=home))
    ctx.__dict__["database"] = engine
    return Counter(
        str(item.status)
        for items in ctx.services().remediation.items_in(repository_ids).values()
        for item in items
    )


def test_the_status_counts_match_the_fold(
    seeded: tuple[Engine, dict[str, UUID]], tmp_path: Path
) -> None:
    engine, repos = seeded
    got = _query(engine, tuple(repos[name] for name in GRANT), group_by=("status",))
    expected = _folded(engine, tmp_path, [repos[name] for name in GRANT])
    assert got == {(status,): float(count) for status, count in expected.items()}


def test_every_status_and_tied_pair_counts_as_stated(
    seeded: tuple[Engine, dict[str, UUID]],
) -> None:
    engine, repos = seeded
    got = _query(engine, tuple(repos[name] for name in GRANT), group_by=("status",))
    expected = Counter(status for repo, _, status in ITEMS if repo in GRANT)
    assert got == {(status,): float(count) for status, count in expected.items()}


def test_nothing_outside_the_grant_contributes(
    seeded: tuple[Engine, dict[str, UUID]],
) -> None:
    engine, repos = seeded
    got = _query(engine, tuple(repos[name] for name in GRANT), group_by=("repository",))
    assert {key[0] for key in got} == {str(repos[name]) for name in GRANT}
    assert sum(got.values()) == sum(1 for repo, _, _ in ITEMS if repo in GRANT)


def test_the_subject_refuses_what_it_does_not_serve(
    seeded: tuple[Engine, dict[str, UUID]],
) -> None:
    engine, repos = seeded
    granted = tuple(repos[name] for name in GRANT)
    with pytest.raises(ValidationError, match="does not group by"):
        _query(engine, granted, group_by=("state",))
    with pytest.raises(ValidationError, match="does not measure"):
        _query(engine, granted, measures=("findings",))
    with pytest.raises(ValidationError, match="does not filter by"):
        _query(engine, granted, where={"severity": ("high",)})


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_assessment_without_a_reasoned_decision_is_not_a_work_item(
    backend: str, tmp_path: Path
) -> None:
    with contract_db(backend, tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            s = Seed(uow)
            repo = s.repository(url="https://github.com/example-org/svc")
            quiet = s.assessment(s.repository_ref(repo), kind="remediation", occurred_at=T0)
            s.decision(s.finding(repo, title="never reasoned"), assessment_id=quiet.id, actor=None)
            second = s.repository_ref(repo, sha="b" * 40)
            said = s.assessment(second, kind="remediation", occurred_at=T0)
            s.decision(
                s.finding(repo, title="reasoned"),
                assessment_id=said.id,
                actor=None,
                reason="forked",
                occurred_at=T0,
            )
            uow.commit()
        results = _service(engine).query(
            DashboardQuery(subject="work_items", measures=("work_items",), group_by=("status",))
        )
        assert {(row.groups["status"], row.measures["work_items"]) for row in results.rows} == {
            ("forked", 1.0)
        }


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_tie_at_one_moment_breaks_on_the_decision_id_as_the_fold_does(
    backend: str, tmp_path: Path
) -> None:
    with contract_db(backend, tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            s = Seed(uow)
            repo = s.repository(url="https://github.com/example-org/svc")
            opened = s.assessment(s.repository_ref(repo), kind="remediation", occurred_at=T0)
            for reason in ("checks_passed", "checks_failed"):
                s.decision(
                    s.finding(repo, title=reason),
                    assessment_id=opened.id,
                    actor=None,
                    reason=reason,
                    occurred_at=T0,
                )
            uow.commit()
            repository_id = repo.id
        got = _query(engine, (repository_id,), group_by=("status",))
        expected = _folded(engine, tmp_path, [repository_id])
        assert got == {(status,): float(count) for status, count in expected.items()}
        assert sum(got.values()) == 1


def test_the_step_ordinal_covers_every_status() -> None:
    sql = _facts_sql(Subject.WORK_ITEMS, products=False)
    assert all(f"WHEN '{status}'" in sql for status in RemediationStatus)


def test_the_grant_constrains_the_ranked_decisions() -> None:
    sql = _facts_sql(Subject.WORK_ITEMS, products=False, scoped=True)
    ranked = sql[sql.index("FROM decision") : sql.index(") said")]
    assert "srr.repository_id IN" in ranked

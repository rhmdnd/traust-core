from __future__ import annotations

from fastapi.testclient import TestClient


def test_healthz_answers_without_auth_and_carries_a_request_id(client: TestClient) -> None:
    response = client.get("/v1/healthz")
    assert (response.status_code, response.json()) == (200, {"status": "ok"})
    assert len(response.headers["X-Request-ID"]) == 32


def test_readyz_reports_ready_when_the_dependencies_answer(client: TestClient) -> None:
    response = client.get("/v1/readyz")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "checks": {"database": "ok", "migrations": "ok", "object_store": "ok"},
    }


def test_readyz_reports_unavailable_when_the_database_is_down(
    client: TestClient,
    monkeypatch,
) -> None:
    from traust_core.v1.rest.health import routes

    def boom(_ctx: object) -> None:
        raise RuntimeError("database unreachable")

    monkeypatch.setattr(routes, "_check_database", boom)
    monkeypatch.setattr(routes, "_check_migrations", lambda _ctx: None)
    response = client.get("/v1/readyz")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "unavailable"
    assert body["checks"]["database"] == "failed"
    assert body["checks"]["migrations"] == "ok"
    assert body["checks"]["object_store"] == "ok"
    # the body never echoes the underlying error
    assert "unreachable" not in response.text


def test_readyz_reports_unavailable_when_the_object_store_is_unwritable(
    client: TestClient,
    monkeypatch,
) -> None:
    from traust_core.v1.rest.health import routes

    def boom(_ctx: object) -> None:
        raise OSError("read-only file system")

    monkeypatch.setattr(routes, "_check_object_store", boom)
    response = client.get("/v1/readyz")
    assert response.status_code == 503
    body = response.json()
    assert body["checks"]["object_store"] == "failed"
    assert body["checks"]["database"] == "ok"
    assert body["checks"]["migrations"] == "ok"


def test_readyz_names_the_channel_when_the_store_is_behind(
    client: TestClient,
    monkeypatch,
) -> None:
    # the blue-green diagnosis: "DB down" must read differently from
    # "DB behind the db-contract channel"
    from traust_contracts.v1.migrations import Upgrade

    from traust_core.v1.context import Context

    upgrade = Upgrade("0002_future_change", "a" * 64, ("SELECT 1;",))
    monkeypatch.setattr(Context, "pending_db_upgrades", lambda self: [upgrade])

    response = client.get("/v1/readyz")
    assert response.status_code == 503
    body = response.json()
    assert body["checks"]["migrations"] == "failed"
    assert body["checks"]["database"] == "ok"
    assert body["checks"]["object_store"] == "ok"
    # the unauthenticated body never echoes the migration names
    assert "0002_future_change" not in response.text

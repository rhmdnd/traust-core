from __future__ import annotations

import json
import logging
import shutil
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
import uvicorn
from fastapi import FastAPI
from pydantic import SecretStr

from traust_core.v1.context import Config, Context
from traust_core.v1.models.identity import Credential
from traust_core.v1.providers.model_catalog import RegistryModelCatalog
from traust_core.v1.rest import server
from traust_core.v1.services.retention import ArtifactRetention, Pruned, Sweep

REGISTRY = Path(__file__).parents[2] / "fixtures" / "operations" / "model-registry.yaml"


def test_traust_server_serves_the_configured_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\n")
    ran: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: ran.update(app=app, **kw))
    server.main(["--config", str(config), "--port", "9001"])
    assert isinstance(ran["app"], FastAPI)
    assert ran["app"].state.context.config.home == tmp_path
    assert (ran["host"], ran["port"]) == ("127.0.0.1", 9001)
    assert ran["app"].state.context.advisories is not None
    logging.getLogger("traust_core.rest.access").info("server access event")
    records = (tmp_path / "logs" / "traust.log").read_text().splitlines()
    messages = [json.loads(line)["message"] for line in records]
    assert messages[0].startswith("no model-registry.yaml beside")  # spend stays unpriced
    assert messages[1:] == ["server access event"]


def test_traust_server_prices_spend_from_the_rate_card_beside_the_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\n")
    shutil.copy(REGISTRY, tmp_path / "model-registry.yaml")
    ran: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: ran.update(app=app, **kw))
    server.main(["--config", str(config), "--port", "9001"])
    context = ran["app"].state.context
    assert isinstance(context.model_catalog, RegistryModelCatalog)
    assert context.model_catalog.check().ready
    records = (tmp_path / "logs" / "traust.log").read_text().splitlines()
    assert json.loads(records[0])["message"] == (
        f"model registry (rate card) loaded from {tmp_path / 'model-registry.yaml'}"
    )


def local(tmp_path: Path, trusted: bool = True) -> Path:
    config = tmp_path / "traust.yaml"
    identity = "identity:\n  trust_local: true\n" if trusted else ""
    config.write_text(f"home: {tmp_path}\n{identity}")
    return config


@pytest.mark.parametrize(
    ("args", "kind"), [(["me@example.com"], "human"), (["runner-1", "--machine"], "machine")]
)
def test_token_mints_what_the_local_server_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], args: list[str], kind: str
) -> None:
    config = local(tmp_path)
    server.main(["--config", str(config), "token", *args])
    token = capsys.readouterr().out.strip()
    context = Context(Config.from_file(config))
    assert context.identity is not None
    principal = context.identity.authenticate(Credential(token=SecretStr(token)))
    assert (principal.identity, principal.kind) == (args[0], kind)


def test_token_refuses_a_server_that_does_not_trust_its_local_issuer(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="trust_local"):
        server.main(["--config", str(local(tmp_path, trusted=False)), "token", "me@example.com"])


def test_token_needs_an_identity(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        server.main(["--config", str(local(tmp_path)), "token"])


def test_sweep_says_so_when_the_config_sets_no_window(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match=r"sets no retention\.artifacts window"):
        server.main(["--config", str(local(tmp_path)), "sweep"])


def test_sweep_prints_what_each_configured_kind_gave_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "traust.yaml"
    config.write_text(
        f"home: {tmp_path}\nretention:\n  artifacts:\n    repo-liveness: 7d\n"
        "    insight-builds: 3d\n"
    )
    swept = Sweep(
        kinds=(
            Pruned(
                kind="insight-builds", window=timedelta(days=3), deleted=4, retained=1, unreadable=0
            ),
            Pruned(
                kind="repo-liveness", window=timedelta(days=7), deleted=2, retained=0, unreadable=1
            ),
        )
    )
    monkeypatch.setattr(Context, "retention", lambda self, uow: _stub(swept))

    server.main(["--config", str(config), "sweep"])

    assert capsys.readouterr().out.splitlines() == [
        "insight-builds: deleted 4 document(s) older than 3 days, 0:00:00, "
        "kept 1 still referenced, 0 unreadable",
        "repo-liveness: deleted 2 document(s) older than 7 days, 0:00:00, "
        "kept 0 still referenced, 1 unreadable",
    ]


def _stub(swept: Sweep) -> ArtifactRetention:
    return cast(ArtifactRetention, SimpleNamespace(sweep=lambda **_: swept))


def test_sweep_fails_the_command_when_a_kind_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A scheduler reads the exit status: a pass that stopped on a store failure is not success."""
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\nretention:\n  artifacts:\n    repo-liveness: 7d\n")
    swept = Sweep(
        kinds=(
            Pruned(
                kind="repo-liveness",
                window=timedelta(days=7),
                deleted=3,
                retained=0,
                unreadable=0,
                stopped="RepositoryError",
            ),
        )
    )
    monkeypatch.setattr(Context, "retention", lambda self, uow: _stub(swept))

    with pytest.raises(SystemExit) as raised:
        server.main(["--config", str(config), "sweep"])

    assert raised.value.code == 1
    assert capsys.readouterr().out.strip().endswith("stopped on RepositoryError")


def test_sweep_passes_full_through_to_the_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\nretention:\n  artifacts:\n    repo-liveness: 7d\n")
    asked: list[bool] = []

    def sweep(*, full: bool = False) -> Sweep:
        asked.append(full)
        return Sweep()

    monkeypatch.setattr(
        Context,
        "retention",
        lambda self, uow: cast(ArtifactRetention, SimpleNamespace(sweep=sweep)),
    )

    server.main(["--config", str(config), "sweep", "--full"])

    assert asked == [True]

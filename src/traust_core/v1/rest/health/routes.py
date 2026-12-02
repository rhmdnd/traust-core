from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from traust_core.v1.models.base import Dto
from traust_core.v1.repositories.objects.store import ObjectKey
from traust_core.v1.repositories.sql import database_answers

router = APIRouter(tags=["health"])

log = logging.getLogger(__name__)


class Health(Dto):
    status: str


class Ready(Dto):
    status: str
    checks: dict[str, str]


@router.get("/v1/healthz")
async def healthz() -> Health:
    """Liveness: the process answers. No auth, no database."""
    return Health(status="ok")


def _check_database(ctx: Any) -> None:
    database_answers(ctx.database)


def _check_object_store(ctx: Any) -> None:
    if ctx.config.artifacts.s3 is not None:
        # A HEAD against a never-written key: proves the bucket, the credentials and the
        # endpoint without leaving probe bytes behind (the store has no delete).
        ctx.object_store.exists(ObjectKey.parse(".healthz-probe"))
        return
    root = ctx.config.artifacts_path()
    root.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=root, prefix=".healthz-probe-")
    try:
        os.close(fd)
    finally:
        Path(tmp).unlink()


@router.get("/v1/readyz", response_model=None)
async def readyz(request: Request) -> JSONResponse | Ready:
    """Readiness: the dependencies a request needs are reachable. No auth; the body
    names only ok/failed per check, never the error."""
    ctx = request.app.state.context
    checks: dict[str, str] = {}
    ok = True

    # Config: the context was built (its config parsed and validated) to serve this
    # request at all — name the check so the probe output is self-describing.
    try:
        _ = ctx.config.home
        checks["config"] = "ok"
    except Exception:
        log.warning("readyz: config check failed", exc_info=True)
        checks["config"] = "failed"
        ok = False

    try:
        _check_database(ctx)
        checks["database"] = "ok"
    except Exception:
        log.warning("readyz: database check failed", exc_info=True)
        checks["database"] = "failed"
        ok = False

    try:
        _check_object_store(ctx)
        checks["object_store"] = "ok"
    except Exception:
        log.warning("readyz: object store check failed", exc_info=True)
        checks["object_store"] = "failed"
        ok = False

    if not ok:
        body = Ready(status="unavailable", checks=checks).model_dump(mode="json")
        return JSONResponse(status_code=503, content=body)
    return Ready(status="ready", checks=checks)

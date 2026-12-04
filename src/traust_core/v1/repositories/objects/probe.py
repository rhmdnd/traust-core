"""The readiness probe's object-store check: the repositories layer owns the stores,
so the REST layer asks here rather than branching inline (the layering rule, the same
one the database probe follows)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from traust_core.v1.repositories.objects.store import ObjectKey, ObjectStore

PROBE_KEY = ObjectKey.parse(".healthz-probe")


def object_store_answers(
    store: ObjectStore,
    *,
    s3_configured: bool,
    local_root: Path | None,
) -> None:
    """Raise on any failure. With S3 configured, a HEAD against a never-written key
    proves the bucket, the credentials and the endpoint without leaving probe bytes
    behind (the store has no delete). Local: write and unlink a probe file — the
    artifact directory is the PVC the store writes to, so writability is the check."""
    if s3_configured:
        store.exists(PROBE_KEY)
        return
    if local_root is None:
        raise ValueError("local object store without an artifacts path")
    local_root.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=local_root, prefix=".healthz-probe-")
    try:
        os.close(fd)
    finally:
        Path(tmp).unlink()

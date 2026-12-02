"""Artifact retention: an artifact kind's bytes past its configured window are deleted.

Only the bytes: the artifact table is append-only (its rows reject UPDATE and DELETE), so a
pruned document keeps its row (id, digest, uri) and its content answers 404, while its metadata
still reads. Kinds the config does not name are kept forever, and assessment-held documents are
never pruned — they are the audit record, not a cadence's snapshot.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from datetime import datetime, timedelta
from uuid import UUID

from traust_core.v1.errors import RepositoryError, ValidationError
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.models.base import Dto
from traust_core.v1.providers.clock import Clock
from traust_core.v1.repositories.objects.store import ObjectKey, ObjectStore
from traust_core.v1.repositories.traust.assessments import AssessmentsUnitOfWork

log = logging.getLogger(__name__)
_BATCH = 500  # expired documents read per page of one kind's pass


class Pruned(Dto):
    """One kind's pass: removed, still referenced by a surviving row, unreadable rows."""

    kind: str
    window: timedelta
    deleted: int
    retained: int
    unreadable: int


class Sweep(Dto):
    """The pass over every configured kind."""

    kinds: tuple[Pruned, ...] = ()


class ArtifactRetention:
    """Delete an artifact kind's bytes past its window; a kind with no window is left alone."""

    def __init__(
        self,
        objects: ObjectStore,
        uow: AssessmentsUnitOfWork,
        clock: Clock,
        windows: Mapping[str, timedelta],
    ) -> None:
        self._objects = objects
        self._uow = uow
        self._clock = clock
        self._windows = dict(windows)

    def sweep(self) -> Sweep:
        """Every configured kind, by name for a stable log and result."""
        return Sweep(
            kinds=tuple(
                pruned for kind in sorted(self._windows) if (pruned := self.prune(kind)) is not None
            )
        )

    def prune(self, kind: str) -> Pruned | None:
        """One kind's expired imported documents; None when the config gives the kind no window."""
        window = self._windows.get(kind)
        if window is None:
            return None
        cutoff = self._clock.now() - window
        kept: set[str] | None = None
        deleted = retained = unreadable = 0
        after: tuple[datetime, UUID] | None = None
        while rows := self._expired(kind, cutoff, after):
            if kept is None:  # a kind with nothing expired reads its protected set never
                kept = self._kept(kind, cutoff)
            for row in rows:
                try:
                    key = ObjectKey.parse(row.uri)
                except ValidationError:
                    unreadable += 1
                    continue
                if row.uri in kept:
                    retained += 1
                    continue
                # The row cannot be marked pruned (append-only), so an expired document is
                # re-read every pass; asking the store first keeps that to one cheap call
                # instead of a delete per document for the life of the kind.
                if not self._objects.exists(key):
                    continue
                try:
                    self._objects.delete(key)
                except RepositoryError as e:
                    # Stop the kind at the first refused deletion: a store that is down (or a
                    # volume read-only) would otherwise be hammered once per document. The pass
                    # that follows retries, and every deletion is idempotent.
                    log.warning(
                        "artifact retention stopped kind=%s after %d deleted (%s)",
                        kind,
                        deleted,
                        type(e).__name__,
                    )
                    return Pruned(
                        kind=kind,
                        window=window,
                        deleted=deleted,
                        retained=retained,
                        unreadable=unreadable,
                    )
                deleted += 1
            assert rows[-1].created_at is not None and rows[-1].id is not None
            after = (rows[-1].created_at, rows[-1].id)
        if deleted or retained or unreadable:
            log.info(
                "artifact retention kind=%s window=%s deleted=%d retained=%d unreadable=%d",
                kind,
                window,
                deleted,
                retained,
                unreadable,
            )
        return Pruned(
            kind=kind, window=window, deleted=deleted, retained=retained, unreadable=unreadable
        )

    def _kept(self, kind: str, cutoff: datetime) -> set[str]:
        with self._uow as uow:
            return uow.artifacts.uris_kept(kind, cutoff)

    def _expired(
        self, kind: str, cutoff: datetime, after: tuple[datetime, UUID] | None
    ) -> list[Artifact]:
        with self._uow as uow:
            return uow.artifacts.list_imported_before(kind, cutoff, limit=_BATCH, after=after)

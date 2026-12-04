"""Phase lines with elapsed time on stderr, so a long harness run shows where it is."""

from __future__ import annotations

import re
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from time import perf_counter

_TARGET = re.compile(r"\s*(?:INSERT INTO|UPDATE|DELETE FROM|VACUUM \([^)]*\))\s+([\w.]+)", re.I)


def say(message: str) -> None:
    print(f"perf: {message}", file=sys.stderr, flush=True)


@contextmanager
def phase(name: str) -> Iterator[None]:
    say(f"{name} …")
    start = perf_counter()
    try:
        yield
    except BaseException:
        say(f"{name} failed after {perf_counter() - start:.1f}s")
        raise
    say(f"{name} done in {perf_counter() - start:.1f}s")


def narrated(statements: Sequence[str]) -> Iterator[str]:
    total = len(statements)
    for index, statement in enumerate(statements, 1):
        target = m.group(1) if (m := _TARGET.match(statement)) else statement.split(None, 1)[0]
        start = perf_counter()
        yield statement
        say(f"  {index}/{total} {target} {perf_counter() - start:.1f}s")

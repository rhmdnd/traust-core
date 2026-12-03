from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from traust_core.v1.errors import ValidationError
from traust_core.v1.models.artifacts import ArtifactDocument, TriageArtifact
from traust_core.v1.services.lint import (
    CitationFiles,
    LintAction,
    LintContext,
    LintRuleId,
    Violation,
)

# file:line (pkg/rbac/scope.go:37, handler.py:112-118); the extension keeps out ratios and times.
CITATION = re.compile(
    r"(?<![\w/])([\w.\-]+(?:/[\w.\-]+)*\.[A-Za-z]{1,6}[a-z0-9]?):(\d{1,6})(?:-\d{1,6})?"
)
_NOT_CITATIONS = ("http://", "https://", "none found", "n/a")


def _is_not_citation(link: str) -> bool:
    """A non-citation: a URL, a disclaimer, or the literal n/a — the 'n/a' check
    must not match a path whose directory boundary spells it (src/main/api.py)."""
    lower = link.lower()
    if any(t in lower for t in _NOT_CITATIONS[:3]):
        return True
    return bool(re.search(r"(?:^|[/\s])n/a(?:$|[/\s])", lower))


_DISMISSALS = {"false_positive", "not_affected", "hardening"}


class VerdictCitations:
    """Every file:line a verdict cites must exist in the checkout and be in range.

    A dismissal resting on evidence that isn't there is the worst triage failure (a real
    vulnerability dropped on invented grounds), so a broken dismissal asks for a fresh vote;
    any other broken verdict asks for review.
    """

    id = LintRuleId("triage.verdict-citations")

    def check(self, subject: ArtifactDocument, context: LintContext) -> list[Violation]:
        if not isinstance(subject, TriageArtifact):
            raise ValidationError(
                f"{self.id} checks triage artifacts, not {type(subject).__name__}"
            )
        if context.files is None:
            raise ValidationError(f"{self.id} needs the target checkout (LintContext.files)")
        return [
            Violation(
                rule=self.id,
                item=f.id,
                message=f"{origin}: {defect}",
                action=(
                    LintAction.RE_VOTE
                    if f.verdict in _DISMISSALS
                    or (f.verdict == "true_positive" and f.kind == "weakness")
                    else LintAction.REVIEW
                ),
            )
            for f in subject.findings
            if f.verdict != "duplicate"
            for path, line, origin in [
                *citations(f.first_links, f.rationale),
                *challenge_citations(f.challenged_vector),
            ]
            if (defect := _defect(context.files, path, line))
        ]


def citations(links: tuple[str, ...], rationale: str | None) -> list[tuple[str, int, str]]:
    """(path, line, where) cited by a verdict, first occurrence of each path:line only."""

    def found() -> Iterator[tuple[str, int, str]]:
        for link in links:
            if not _is_not_citation(link) and (m := CITATION.search(link)):
                yield m[1], int(m[2]), "first_links"
        for m in CITATION.finditer(rationale or ""):
            yield m[1], int(m[2]), "rationale"

    seen: set[tuple[str, int]] = set()
    return [c for c in found() if c[:2] not in seen and not seen.add(c[:2])]


# a challenged metric's citation is a structured field, not prose: any path, extensionless
# files (Makefile:12) included
EVIDENCE_CITATION = re.compile(r"([\w.\-]+(?:/[\w.\-]+)*):(\d{1,6})(?:-\d{1,6})?")


def challenge_citations(challenged: Any) -> list[tuple[str, int | None, str]]:
    """(path, line, where) each changed metric of a challenged vector cites (D10, D13): a
    citation that doesn't resolve refuses the whole verdict's lint, so the proposal isn't
    admitted. One that doesn't parse has no line, and is a defect."""
    if challenged is None:
        return []
    found = []
    for metric in challenged.metrics:
        for evidence in metric.evidence:
            if evidence.kind != "citation":
                continue
            where = f"challenged_vector.{metric.metric}"
            m = EVIDENCE_CITATION.fullmatch(evidence.citation or "")
            found.append((m[1], int(m[2]), where) if m else (evidence.citation or "", None, where))
    return found


def _defect(files: CitationFiles, path: str, line: int | None) -> str | None:
    if line is None:
        return f"{path!r}: not a path:line citation"
    matches = files.matches(path)
    if not matches:
        return f"{path}:{line}: file not found under the checkout"
    counts = [n for n in map(files.line_count, matches) if n is not None]
    if not counts:
        return f"{path}:{line}: unreadable"
    if line < 1 or line > max(counts):
        exact = files.resolve(path) is not None
        where = "" if exact else f" (best suffix match of {len(matches)})"
        return f"{path}:{line}: line out of range ({max(counts)}-line file{where})"
    return None

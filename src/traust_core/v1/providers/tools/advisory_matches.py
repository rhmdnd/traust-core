"""The deterministic scanners' advisory matches, read off their own outputs: the OSV pre-scan's
candidates (`adapters osv`), grype's JSON over a syft SBOM, and govulncheck's candidates
(`adapters govulncheck`). Every field is copied from the tool, never inferred (plan D7, step 3).
A candidate without an installed version (a declared range, a deps.dev resolution), or one whose
advisory id or package identity we can't read, is a lead, not a match: recorded for the report's
`dependency_audit`, never dropped (D7)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from traust_core.v1.errors import ValidationError
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    MatchLead,
    MatchScanner,
    ScannerMatch,
    Version,
    is_advisory_identifier,
)
from traust_core.v1.models.purl import Purl
from traust_core.v1.models.vocabulary import Ecosystem
from traust_core.v1.providers.osv import OSV_NAMES
from traust_core.v1.providers.tools.osv_sbom import parse_purl

Doc = Mapping[str, Any]

# OSV's ecosystem names (the pre-scan's `ecosystem`) back to ours.
_FROM_OSV = {name: eco for eco, name in OSV_NAMES.items()}
# The OS package purl types grype matches with distro data.
_OS_PURL = {"rpm": Ecosystem.RPM, "deb": Ecosystem.DEB, "apk": Ecosystem.APK}
# How the pre-scan knew a version: only these establish what is installed.
_INSTALLED_BASES = frozenset({"locked", "sbom"})
# Why a scanner's match is a lead rather than a match, beyond the pre-scan's version bases.
UNMODELLED_ID = "advisory-id-unmodelled"
UNMODELLED_ECOSYSTEM = "ecosystem-unmodelled"
UNIDENTIFIED_PACKAGE = "package-unidentified"


def _advisory(raw: object, tool: str) -> AdvisoryIdentifier | None:
    text = str(raw or "").strip()
    return AdvisoryIdentifier(text) if text and is_advisory_identifier(text) else None


def from_osv(doc: Doc) -> tuple[list[ScannerMatch], list[MatchLead]]:
    """The OSV pre-scan's candidates: a locked (or SBOM-read) version is a match; a declared
    floor or a deps.dev resolution is a lead. An ecosystem we don't model is skipped."""
    matches: list[ScannerMatch] = []
    leads: list[MatchLead] = []
    for cand in _items(doc, "candidates", "OSV pre-scan"):
        raw_id = str(cand.get("osv_id") or "")
        advisory = _advisory(raw_id, "osv")
        eco = _FROM_OSV.get(str(cand.get("ecosystem") or ""))
        name = str(cand.get("package") or "")
        if not raw_id or not name:
            continue
        version = cand.get("found_version")
        basis = str(cand.get("version_basis") or "unknown")
        if advisory is None:
            advisory, basis = AdvisoryIdentifier(raw_id), UNMODELLED_ID
        elif eco is None:
            basis = UNMODELLED_ECOSYSTEM
        if eco is not None and version and basis in _INSTALLED_BASES:
            matches.append(
                ScannerMatch(
                    advisory=advisory,
                    ecosystem=eco,
                    module=name,
                    installed_version=Version(str(version)),
                    scanner=MatchScanner.OSV,
                )
            )
        else:
            leads.append(
                MatchLead(
                    advisory=advisory,
                    ecosystem=eco,
                    module=name,
                    declared_version=str(version) if version else None,
                    version_basis=basis,
                    scanner=MatchScanner.OSV,
                )
            )
    return matches, leads


def from_grype(doc: Doc) -> tuple[list[ScannerMatch], list[MatchLead]]:
    """grype's matches, the package identity read from each artifact's purl: a language package
    by its ecosystem, an OS package (rpm, deb, apk) by its distro type. One whose purl, version
    or advisory id we can't read is a lead, never guessed from its name."""
    out: list[ScannerMatch] = []
    leads: list[MatchLead] = []
    for match in _items(doc, "matches", "grype"):
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        raw_id = str(vuln.get("id") or "")
        if not raw_id:
            continue
        advisory = _advisory(raw_id, "grype")
        purl = str(artifact.get("purl") or "")
        key = _grype_package(purl) if purl else None
        if advisory is None or key is None or not key[2]:
            leads.append(
                MatchLead(
                    advisory=AdvisoryIdentifier(raw_id),
                    ecosystem=key[0] if key else None,
                    module=key[1] if key else str(artifact.get("name") or purl or "?"),
                    declared_version=str(artifact.get("version") or "") or None,
                    version_basis=UNMODELLED_ID if advisory is None else UNIDENTIFIED_PACKAGE,
                    scanner=MatchScanner.GRYPE,
                )
            )
            continue
        eco, name, version = key
        out.append(
            ScannerMatch(
                advisory=advisory,
                ecosystem=eco,
                module=name,
                installed_version=Version(version),
                scanner=MatchScanner.GRYPE,
            )
        )
    return out, leads


def _grype_package(purl: str) -> tuple[Ecosystem, str, str] | None:
    language = parse_purl(purl)
    if language is not None:
        osv_eco, name, version = language
        eco = _FROM_OSV.get(osv_eco)
        return (eco, name, _go_version(eco, version)) if eco is not None else None
    parsed = Purl.try_parse(purl)
    if parsed is None or parsed.type not in _OS_PURL:
        return None
    return _OS_PURL[parsed.type], parsed.name, parsed.version or ""


def _go_version(eco: Ecosystem, version: str) -> str:
    # parse_purl strips Go's `v` for OSV queries; the SBOM rows we join keep it.
    if eco == Ecosystem.GO and version and version[0].isdigit():
        return f"v{version}"
    return version


def from_govulncheck(doc: Doc) -> list[ScannerMatch]:
    """govulncheck's candidates: the module and version of the vulnerable frame it reported.
    The Go standard library (`stdlib`) is kept as govulncheck names it."""
    out: list[ScannerMatch] = []
    for cand in _items(doc, "candidates", "govulncheck"):
        advisory = _advisory(cand.get("osv_id"), "govulncheck")
        module = str(cand.get("module") or "")
        version = str(cand.get("found_version") or "")
        if advisory is None or not module or not version:
            # govulncheck always names an OSV id, module and version; a frame missing one is
            # malformed output, which the report's govulncheck step records, not a match
            continue
        out.append(
            ScannerMatch(
                advisory=advisory,
                ecosystem=Ecosystem.GO,
                module=module,
                installed_version=Version(version),
                scanner=MatchScanner.GOVULNCHECK,
            )
        )
    return out


def read_matches(
    osv: Doc | None = None, grype: Doc | None = None, govulncheck: Doc | None = None
) -> tuple[list[ScannerMatch], list[MatchLead]]:
    """Every given scanner output's matches and leads, in the order given."""
    matches: list[ScannerMatch] = []
    leads: list[MatchLead] = []
    if osv is not None:
        found, held = from_osv(osv)
        matches += found
        leads += held
    if grype is not None:
        found, held = from_grype(grype)
        matches += found
        leads += held
    if govulncheck is not None:
        matches += from_govulncheck(govulncheck)
    return matches, leads


def _items(doc: Doc, key: str, tool: str) -> Iterable[Doc]:
    if not isinstance(doc, Mapping):
        raise ValidationError(f"{tool} output: expected a JSON object")
    items = doc.get(key)
    if items is None:
        return ()
    if not isinstance(items, list):
        raise ValidationError(f"{tool} output: {key} is not a list")
    return [i for i in items if isinstance(i, Mapping)]

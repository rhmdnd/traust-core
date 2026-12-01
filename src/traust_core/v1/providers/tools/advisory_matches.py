"""The deterministic scanners' advisory matches, read off their own outputs: the OSV pre-scan's
candidates (`adapters osv`), grype's JSON over a syft SBOM, and govulncheck's candidates
(`adapters govulncheck`). Every field is copied from the tool, never inferred (plan D7, step 3).
A candidate that isn't a match yet (no installed version, or an advisory id or package we can't
read) is a lead for the report's `dependency_audit`, never dropped (D7)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from pydantic import JsonValue

from traust_core.v1.errors import ValidationError
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    LeadReason,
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

# A scanner's JSON output, as read off its file.
ScanOutput = Mapping[str, JsonValue]

# OSV's ecosystem names (the pre-scan's `ecosystem`) back to ours.
_FROM_OSV = {name: eco for eco, name in OSV_NAMES.items()}
# The OS package purl types grype matches with distro data.
_OS_PURL = {"rpm": Ecosystem.RPM, "deb": Ecosystem.DEB, "apk": Ecosystem.APK}
# How the pre-scan knew a version: only these establish what is installed.
_INSTALLED_BASES = frozenset({"locked", "sbom"})


def _text(value: object) -> str | None:
    text = str(value).strip() if isinstance(value, (str, int, float)) else ""
    return text or None


def _advisory(raw: str | None) -> AdvisoryIdentifier | None:
    return AdvisoryIdentifier(raw) if raw and is_advisory_identifier(raw) else None


def _mapping(value: object) -> Mapping[str, JsonValue]:
    """A nested object of the tool's output; anything else reads as empty, so a malformed
    field makes the candidate a lead rather than an exception."""
    return value if isinstance(value, Mapping) else {}


def from_osv(doc: ScanOutput) -> tuple[list[ScannerMatch], list[MatchLead]]:
    """The OSV pre-scan's candidates: a locked (or SBOM-read) version is a match; a declared
    floor, a deps.dev resolution or an unreadable candidate is a lead."""
    matches: list[ScannerMatch] = []
    leads: list[MatchLead] = []
    for cand in _items(doc, "candidates", "OSV pre-scan"):
        raw_id = _text(cand.get("osv_id"))
        osv_eco = _text(cand.get("ecosystem"))
        eco = _FROM_OSV.get(osv_eco or "")
        name = _text(cand.get("package"))
        version = _text(cand.get("found_version"))
        basis = _text(cand.get("version_basis"))
        advisory = _advisory(raw_id)
        reason = (
            LeadReason.ADVISORY_ID_UNMODELLED
            if advisory is None
            else LeadReason.PACKAGE_UNIDENTIFIED
            if name is None
            else LeadReason.ECOSYSTEM_UNMODELLED
            if eco is None
            else LeadReason.NO_INSTALLED_VERSION
            if version is None or basis not in _INSTALLED_BASES
            else None
        )
        if reason is None:
            assert advisory is not None and eco is not None and name and version
            matches.append(
                ScannerMatch(
                    advisory=advisory,
                    ecosystem=eco,
                    module=name,
                    installed_version=Version(version),
                    scanner=MatchScanner.OSV,
                )
            )
            continue
        leads.append(
            MatchLead(
                advisory=raw_id,
                ecosystem=eco,
                module=name,
                declared_version=version,
                version_basis=basis,
                reason=reason,
                scanner=MatchScanner.OSV,
            )
        )
    return matches, leads


def from_grype(doc: ScanOutput) -> tuple[list[ScannerMatch], list[MatchLead]]:
    """grype's matches, the package identity read from each artifact's purl: a language package
    by its ecosystem, an OS package (rpm, deb, apk) by its distro type. One whose purl, version
    or advisory id we can't read is a lead, never guessed from its name."""
    matches: list[ScannerMatch] = []
    leads: list[MatchLead] = []
    for match in _items(doc, "matches", "grype"):
        vuln = _mapping(match.get("vulnerability"))
        artifact = _mapping(match.get("artifact"))
        raw_id = _text(vuln.get("id"))
        advisory = _advisory(raw_id)
        purl = _text(artifact.get("purl"))
        key = _grype_package(purl) if purl else None
        if advisory is None or key is None or not key[2]:
            leads.append(
                MatchLead(
                    advisory=raw_id,
                    ecosystem=key[0] if key else None,
                    module=key[1] if key else _text(artifact.get("name")) or purl,
                    declared_version=_text(artifact.get("version")),
                    version_basis=None,
                    reason=(
                        LeadReason.ADVISORY_ID_UNMODELLED
                        if advisory is None
                        else LeadReason.PACKAGE_UNIDENTIFIED
                    ),
                    scanner=MatchScanner.GRYPE,
                )
            )
            continue
        eco, name, version = key
        matches.append(
            ScannerMatch(
                advisory=advisory,
                ecosystem=eco,
                module=name,
                installed_version=Version(version),
                scanner=MatchScanner.GRYPE,
            )
        )
    return matches, leads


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


def from_govulncheck(doc: ScanOutput) -> tuple[list[ScannerMatch], list[MatchLead]]:
    """govulncheck's candidates: the module and version of the vulnerable frame it reported. The
    Go standard library (`stdlib`) is kept as govulncheck names it; a frame missing its module
    or version is a lead."""
    matches: list[ScannerMatch] = []
    leads: list[MatchLead] = []
    for cand in _items(doc, "candidates", "govulncheck"):
        raw_id = _text(cand.get("osv_id"))
        advisory = _advisory(raw_id)
        module = _text(cand.get("module"))
        version = _text(cand.get("found_version"))
        if advisory is None or module is None or version is None:
            leads.append(
                MatchLead(
                    advisory=raw_id,
                    ecosystem=Ecosystem.GO,
                    module=module,
                    declared_version=version,
                    version_basis=None,
                    reason=(
                        LeadReason.ADVISORY_ID_UNMODELLED
                        if advisory is None
                        else LeadReason.PACKAGE_UNIDENTIFIED
                        if module is None
                        else LeadReason.NO_INSTALLED_VERSION
                    ),
                    scanner=MatchScanner.GOVULNCHECK,
                )
            )
            continue
        matches.append(
            ScannerMatch(
                advisory=advisory,
                ecosystem=Ecosystem.GO,
                module=module,
                installed_version=Version(version),
                scanner=MatchScanner.GOVULNCHECK,
            )
        )
    return matches, leads


def read_matches(
    osv: ScanOutput | None = None,
    grype: ScanOutput | None = None,
    govulncheck: ScanOutput | None = None,
) -> tuple[list[ScannerMatch], list[MatchLead]]:
    """Every given scanner output's matches and leads, in the order given."""
    matches: list[ScannerMatch] = []
    leads: list[MatchLead] = []
    for doc, reader in ((osv, from_osv), (grype, from_grype), (govulncheck, from_govulncheck)):
        if doc is not None:
            found, held = reader(doc)
            matches += found
            leads += held
    return matches, leads


def _items(doc: ScanOutput, key: str, tool: str) -> Sequence[Mapping[str, JsonValue]]:
    if not isinstance(doc, Mapping):
        raise ValidationError(f"{tool} output: expected a JSON object")
    items = doc.get(key)
    if items is None:
        # a supplied output without its list is the wrong document, never an empty scan
        raise ValidationError(f"{tool} output: no {key} list (is this the {tool} output?)")
    if not isinstance(items, list):
        raise ValidationError(f"{tool} output: {key} is not a list")
    if any(not isinstance(i, Mapping) for i in items):
        raise ValidationError(f"{tool} output: every {key} entry must be a JSON object")
    return [i for i in items if isinstance(i, Mapping)]

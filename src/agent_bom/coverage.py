"""Detect OS releases whose vulnerability data the local DB does not carry.

Advisory feeds drop end-of-life distro releases. When a release is dropped, the
local DB holds (near-)zero advisory rows for it even though the image is full of
packages from that release — so a scan can report a deceptively low or zero
vulnerability count for a release that is, in reality, riddled with known CVEs.

This module flags that situation so the result is never mistaken for a clean
bill of health. It is a *warning-only* signal: it does not change version
matching, suppression, or which advisories are reported. The per-release
matching is correct; the data is simply absent.

For distro families with a supported advisory source, the check is
data-source-agnostic and threshold-based — it fires for any
``ecosystem:release`` that has many packages present in the image but
(near-)zero advisory rows in the local DB, *while the feed clearly carries the
distro family at other releases*. That last gate keeps it quiet when the local
DB is empty (e.g. a default online scan that resolves against the remote API),
where every release legitimately has zero local rows. RPM packages whose distro
has no supported advisory source are the exception: they are not matched at
all, so they emit an explicit source-unavailable warning even with an empty DB.
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import asdict, dataclass
from typing import Optional, Protocol, Sequence

from agent_bom.core.distro_eol import end_of_life_detail, end_of_life_release
from agent_bom.os_advisory import covered_distro_labels, rpm_advisory_ecosystems


class Package(Protocol):
    """Package coordinates this module reads; ``models.Package`` satisfies it."""

    @property
    def name(self) -> str:
        """Package name."""

    @property
    def version(self) -> str:
        """Package version."""

    @property
    def ecosystem(self) -> str:
        """Package ecosystem."""


_logger = logging.getLogger(__name__)

# ``symlink_within_root`` targets are walked by their real path and
# ``broken_symlink`` (loops, dangling links) has no content, so neither hides
# evidence. A symlink out of the root stays a coverage gap. ``fixture_manifest``
# directories are test inputs of a locked project, not its dependencies.
SCOPE_EXCLUSION_REASONS = frozenset(
    {"directory_policy", "fixture_manifest", "nested_worktree", "repository_ignore", "symlink_within_root", "broken_symlink"}
)


GRAPH_GAP_REASON = "graph_analysis_limited"


def is_graph_analysis_gap(warning: object) -> bool:
    """A graph finding evaluator stopped at a safety bound (not a vuln-data gap)."""
    return isinstance(warning, dict) and warning.get("reason") == GRAPH_GAP_REASON


def is_scope_exclusion(warning: dict) -> bool:
    """Only known filesystem scope receipts are informational exclusions."""
    return (
        warning.get("kind") == "scope_exclusion"
        and warning.get("ecosystem") == "filesystem-discovery"
        and warning.get("reason") in SCOPE_EXCLUSION_REASONS
    )


# An image must carry at least this many packages of a release before a missing
# advisory set is treated as a coverage gap (vs. a single stray package).
_MIN_PACKAGES_FOR_RELEASE = 5
# A release with this few advisory rows (while the family has many) counts as
# uncovered. Kept above zero so a handful of stray rows can't mask an EOL gap.
_MAX_ROWS_FOR_UNCOVERED = 5
# The feed must carry at least this many advisory rows for the distro family
# (across all releases) before we conclude "carried generally, just not this
# release". This gates out the empty/absent-DB case where every release has zero
# local rows and the remote API is the live source.
_MIN_FAMILY_ROWS = 50

# Display families for RPM distros that have no supported advisory feed. Any
# other unresolved RPM distro is labelled by its os-release ID, and one with no
# ID at all by ``_UNKNOWN_RPM_FAMILY``.
_UNSUPPORTED_RPM_FAMILY_ALIASES = {
    "amzn": "amazon-linux",
    "amazon": "amazon-linux",
    "amazon linux": "amazon-linux",
    "ol": "oracle-linux",
    "oracle": "oracle-linux",
    "oracle linux": "oracle-linux",
    "sles": "sles",
    "sled": "sles",
    "suse": "sles",
    "redhat": "rhel",
    "red hat": "rhel",
    "red hat enterprise linux": "rhel",
}
_UNKNOWN_RPM_FAMILY = "rpm-unknown-distro"


@dataclass(frozen=True)
class CoverageWarning:
    """A structured warning that a release's advisory coverage is incomplete."""

    ecosystem: str  # distro family, e.g. "debian"
    release: str  # release identifier as stored in the DB, e.g. "debian:10"
    reason: str  # short machine-readable reason code
    detail: str  # human-readable explanation
    package_count: int  # OS packages of this release found in the scan target
    advisory_rows: int  # advisory rows the local DB holds for this release

    def to_dict(self) -> dict:
        return asdict(self)


def _surface(warning: dict, *, replace: bool = False) -> None:
    try:
        from agent_bom.scanners.state import record_coverage_warning

        record_coverage_warning(warning, replace=replace)
    except Exception:  # noqa: BLE001 - warning surfacing must never break a scan
        pass


SCAN_NOTE_KIND = "scan_note"


def is_scan_note(warning: object) -> bool:
    """An informational run note: shown on every surface, never a coverage gap."""
    return isinstance(warning, dict) and warning.get("kind") == SCAN_NOTE_KIND


SCAN_INPUT_GAP_KIND = "scan_input_gap"


def is_scan_input_gap(warning: object) -> bool:
    """An input a scanner skipped (oversized, unreadable, unsafe); rolled up on the console."""
    return isinstance(warning, dict) and warning.get("kind") == SCAN_INPUT_GAP_KIND


def record_scan_note(*, ecosystem: str, path: str, reason: str, detail: str, replace: bool = False) -> None:
    """Record a scan-run note about how evidence was obtained (deduped per path).

    ``replace`` updates an earlier note for the same path, for receipts whose
    detail accumulates across scanner batches.
    """
    note = CoverageWarning(
        ecosystem=ecosystem,
        release=f"{ecosystem}-note:{path}",
        reason=reason,
        detail=detail,
        package_count=0,
        advisory_rows=0,
    ).to_dict()
    _logger.info("Scan note (%s): %s", path, detail)
    _surface({**note, "kind": SCAN_NOTE_KIND}, replace=replace)


def record_manifest_parse_warning(*, ecosystem: str, path: str, detail: str) -> None:
    """Record a coverage warning for a manifest that failed to parse.

    A malformed dependency manifest (invalid ``package.json``, unclosed
    ``pom.xml``, …) otherwise scans to zero packages for that ecosystem with no
    signal — indistinguishable from a project that genuinely has no
    dependencies. Emit a structured coverage warning (deduped per path) plus a
    stderr log so operators know the ecosystem was not actually covered.
    """
    warning = CoverageWarning(
        ecosystem=ecosystem,
        release=f"{ecosystem}:{path}",
        reason="manifest_parse_error",
        detail=detail,
        package_count=0,
        advisory_rows=0,
    )
    _logger.warning("Manifest not scanned (%s): %s", path, detail)
    _surface(warning.to_dict())


def record_scan_input_warning(*, scanner: str, path: str, reason: str, detail: str) -> None:
    """Record a structured warning when a scanner cannot inspect an input.

    Best-effort scanners should continue past one unreadable or deliberately
    bounded input, but that branch must not be indistinguishable from a clean
    analysis. The warning is intentionally free of raw exception text so scan
    artifacts cannot expose local paths, credentials, or platform details.
    """
    warning = CoverageWarning(
        ecosystem=scanner,
        release=f"{scanner}:{path}",
        reason=reason,
        detail=detail,
        package_count=0,
        advisory_rows=0,
    )
    # Per-input detail stays in the report; the console prints one rolled-up line instead.
    _logger.debug("Input not scanned (%s/%s): %s", scanner, path, detail)
    _surface({**warning.to_dict(), "kind": SCAN_INPUT_GAP_KIND})


def covered_os_distros(conn: sqlite3.Connection) -> list[str]:
    """Return the OS-distro families the local DB actually carries advisories for.

    Reads the distinct ``affected.ecosystem`` values and maps them to human
    distro labels via :func:`agent_bom.os_advisory.covered_distro_labels`. This is
    the honest "which distros are active" signal for the scan/DB status surface —
    derived from the data present, never an aspirational static list, so we never
    overclaim coverage the DB does not hold.
    """

    try:
        rows = conn.execute("SELECT DISTINCT ecosystem FROM affected").fetchall()
    except sqlite3.Error as exc:  # pragma: no cover - defensive
        _logger.debug("Could not read OS-distro coverage: %s", exc)
        return []
    return covered_distro_labels(str(r[0]) for r in rows if r and r[0])


def _release_key(pkg: "Package") -> Optional[tuple[str, str]]:
    """Return ``(family, db_release_key)`` for an OS package with a known release.

    The DB stores distro advisories with a release-suffixed, lowercased
    ecosystem (``debian:10``, ``ubuntu:22.04``, ``alpine:v3.18``). This mirrors
    that key so coverage can be counted per release. Returns ``None`` for
    packages without a concrete release (no per-release coverage claim possible).
    """
    eco = (pkg.ecosystem or "").lower()
    distro_name = (getattr(pkg, "distro_name", None) or "").lower()
    distro_version = (getattr(pkg, "distro_version", None) or "").strip()
    if not distro_version:
        return None
    if eco == "deb":
        if distro_name == "debian":
            from agent_bom.package_utils import debian_release_branch

            return ("debian", f"debian:{debian_release_branch(distro_version)}")
        if distro_name == "ubuntu":
            from agent_bom.package_utils import ubuntu_release_branch

            return ("ubuntu", f"ubuntu:{ubuntu_release_branch(distro_version)}")
        return None
    if eco == "apk":
        # Alpine advisories are stored per minor branch (``alpine:v3.16``); truncate
        # the point release so coverage counts rows instead of a false absence.
        from agent_bom.package_utils import alpine_release_branch

        return ("alpine", f"alpine:{alpine_release_branch(distro_version)}")
    if eco == "rpm":
        # RPM distros had no branch here at all, so `detect_release_coverage_gaps`
        # could never fire for one — an RPM parser that silently produced nothing
        # had no backstop, which is how a RHEL false-clean went unnoticed.
        #
        # Keyed on the major release, which is how the advisory rows are stored.
        # Only the families the DB actually carries are mapped; anything else
        # returns None rather than inventing a key that would report a real feed
        # as missing.
        major = distro_version.split(".", 1)[0].strip()
        if not major:
            return None
        rpm_families = {
            "rhel": ("rhel", f"red hat:enterprise_linux:{major}"),
            "redhat": ("rhel", f"red hat:enterprise_linux:{major}"),
            "red hat enterprise linux": ("rhel", f"red hat:enterprise_linux:{major}"),
            "almalinux": ("almalinux", f"almalinux:{major}"),
            "alma": ("almalinux", f"almalinux:{major}"),
            "rocky": ("rocky", f"rocky linux:{major}"),
            "rocky linux": ("rocky", f"rocky linux:{major}"),
        }
        return rpm_families.get(distro_name)
    return None


def _open_readonly_db() -> Optional[sqlite3.Connection]:
    try:
        from agent_bom.db.schema import DB_PATH, open_existing_db_readonly

        if not DB_PATH.exists():
            return None
        return open_existing_db_readonly(DB_PATH)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("coverage check could not open local DB: %s", exc)
        return None


def _count_family_rows(conn: sqlite3.Connection, family: str) -> int:
    row = conn.execute(
        "SELECT COUNT(*) FROM affected WHERE ecosystem LIKE ?",
        (f"{family}:%",),
    ).fetchone()
    return int(row[0]) if row else 0


def _count_release_rows(conn: sqlite3.Connection, release_key: str) -> int:
    # Some releases carry sub-suffixed variants (e.g. ``ubuntu:22.04:lts``).
    row = conn.execute(
        "SELECT COUNT(*) FROM affected WHERE ecosystem = ? OR ecosystem LIKE ?",
        (release_key, f"{release_key}:%"),
    ).fetchone()
    return int(row[0]) if row else 0


def _unsupported_rpm_release(pkg: "Package") -> Optional[tuple[str, str]]:
    """Return ``(family, release)`` for an RPM package no supported feed covers.

    Mirrors the matcher exactly: an RPM package matches only when
    ``rpm_advisory_ecosystems`` resolves its distro, so every package it does
    not resolve is unscanned and must be reported, never counted as clean.
    """
    if (pkg.ecosystem or "").lower() != "rpm":
        return None

    distro_name = (getattr(pkg, "distro_name", None) or "").strip().lower()
    distro_version = (getattr(pkg, "distro_version", None) or "").strip()
    if rpm_advisory_ecosystems(distro_name, distro_version, for_local_db=True):
        return None
    family = _UNSUPPORTED_RPM_FAMILY_ALIASES.get(distro_name, distro_name) or _UNKNOWN_RPM_FAMILY
    major = distro_version.split(".", 1)[0].strip() or "unknown"
    return family, f"{family}:{major}"


def _source_unavailable_warning(family: str, release: str, pkg_count: int) -> dict:
    subject = "an unidentified RPM distro" if family == _UNKNOWN_RPM_FAMILY else release
    return CoverageWarning(
        ecosystem=family,
        release=release,
        reason="advisory_source_unavailable",
        detail=(
            f"Vulnerability coverage for {subject} is unavailable: Agent-Bom inventoried "
            f"{pkg_count} RPM package(s), but no supported, version-verified advisory feed "
            "is configured for this distro release, so they were not matched against any "
            "advisories. Findings may under-report and a low or zero vulnerability count is "
            "not a clean bill of health."
        ),
        package_count=pkg_count,
        advisory_rows=0,
    ).to_dict()


def _record_end_of_life_notes(packages: Sequence["Package"]) -> dict[tuple[str, str], int]:
    """Record one informational note per end-of-life OS release; returns an empty tally to seed the caller."""
    counts: dict[tuple[str, str], int] = {}
    for pkg in packages:
        key = _release_key(pkg)
        if key is not None:
            counts[key] = counts.get(key, 0) + 1
    for (family, release_key), count in sorted(counts.items()):
        record = end_of_life_release(release_key)
        if record is not None:
            record_scan_note(ecosystem=family, path=release_key, reason="distro_end_of_life", detail=end_of_life_detail(record, count))
    return {}


# OSV publishes per-CVE Debian records (``DEBIAN-CVE-*``) only for supported
# releases; after end of life a live ``Debian:<n>`` query returns DSA/DLA
# advisories alone. The Debian Security Tracker keeps the release, so local
# tracker rows are what complete the answer.
_LIVE_FEED_PARTIAL_AFTER_EOL = frozenset({"debian"})


def _live_feed_partial_warnings(candidates: dict[tuple[str, str], int], conn: Optional[sqlite3.Connection]) -> list[dict]:
    warnings: list[dict] = []
    for (family, release_key), pkg_count in sorted(candidates.items()):
        if family not in _LIVE_FEED_PARTIAL_AFTER_EOL or end_of_life_release(release_key) is None:
            continue
        release_rows = 0
        if conn is not None:
            try:
                release_rows = _count_release_rows(conn, release_key)
            except sqlite3.Error as exc:
                _logger.debug("coverage check release count failed for %s: %s", release_key, exc)
        if release_rows > _MAX_ROWS_FOR_UNCOVERED:
            continue
        warnings.append(
            CoverageWarning(
                ecosystem=family,
                release=release_key,
                reason="release_live_feed_partial",
                detail=(
                    f"Vulnerability coverage for {release_key} is incomplete: the release is end of life and the "
                    f"live advisory feed now carries only {family} security advisories for it, not every fixed "
                    f"CVE, and the local DB holds no {release_key} tracker data. {pkg_count} package(s) may be "
                    f"under-reported. Run `agent-bom db update --source {family}` for full coverage."
                ),
                package_count=pkg_count,
                advisory_rows=release_rows,
            ).to_dict()
        )
    return warnings


def _release_absent_warning(family: str, release_key: str, family_rows: int, release_rows: int, pkg_count: int) -> dict:
    return CoverageWarning(
        ecosystem=family,
        release=release_key,
        reason="release_advisories_absent",
        detail=(
            f"Vulnerability coverage for {release_key} is incomplete. The local "
            f"advisory data carries {family_rows} advisories for {family} overall but "
            f"only {release_rows} for {release_key}, while this scan target has "
            f"{pkg_count} {family} package(s) from that release. This release is "
            f"likely end-of-life and no longer carried by the data source — results "
            f"UNDER-report and a low or zero vulnerability count is NOT a clean bill "
            f"of health. Re-scan against a source that tracks end-of-life releases."
        ),
        package_count=pkg_count,
        advisory_rows=release_rows,
    ).to_dict()


def detect_release_coverage_gaps(
    packages: Sequence["Package"],
    *,
    conn: Optional[sqlite3.Connection] = None,
) -> list[dict]:
    """Return coverage warnings for OS releases the local DB does not carry.

    Args:
        packages: scanned packages (OS packages must carry ``distro_name`` /
            ``distro_version`` for a per-release coverage claim).
        conn: optional read-only DB connection; opened (and closed) internally
            when not supplied.

    Returns:
        A list of :class:`CoverageWarning` dicts — empty when coverage looks
        complete or the local DB has no data for the relevant distro families.
    """
    groups: dict[tuple[str, str], int] = {}
    unsupported: dict[tuple[str, str], int] = _record_end_of_life_notes(packages)
    for pkg in packages:
        source_gap = _unsupported_rpm_release(pkg)
        if source_gap is not None:
            unsupported[source_gap] = unsupported.get(source_gap, 0) + 1
            continue
        key = _release_key(pkg)
        if key is None:
            continue
        groups[key] = groups.get(key, 0) + 1

    warnings = [_source_unavailable_warning(family, release, count) for (family, release), count in sorted(unsupported.items())]
    supported_candidates = {key: count for key, count in groups.items() if count >= _MIN_PACKAGES_FOR_RELEASE}
    if not supported_candidates:
        return warnings

    owns_conn = False
    if conn is None:
        conn = _open_readonly_db()
        owns_conn = conn is not None
    live_gaps = _live_feed_partial_warnings(supported_candidates, conn)
    warnings.extend(live_gaps)
    if conn is None:
        return warnings
    live_gap_releases = {gap["release"] for gap in live_gaps}

    try:
        for (family, release_key), pkg_count in sorted(supported_candidates.items()):
            if release_key in live_gap_releases:
                continue
            try:
                family_rows = _count_family_rows(conn, family)
            except sqlite3.Error as exc:
                _logger.debug("coverage check family count failed for %s: %s", family, exc)
                continue
            if family_rows < _MIN_FAMILY_ROWS:
                # Feed doesn't carry this distro family at all (or DB empty) — not
                # a per-release gap; the remote/online path covers it instead.
                continue
            release_rows = _count_release_rows(conn, release_key)
            if release_rows > _MAX_ROWS_FOR_UNCOVERED:
                continue
            warnings.append(_release_absent_warning(family, release_key, family_rows, release_rows, pkg_count))
        return warnings
    finally:
        if owns_conn:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


def package_db_key(pkg: "Package") -> str:
    """Stable scan key used for local DB coverage and OSV fallback decisions."""
    from agent_bom.package_utils import normalize_package_name

    return f"{pkg.ecosystem.lower()}:{normalize_package_name(pkg.name, pkg.ecosystem)}@{pkg.version}"


def osv_fallback_db_keys(
    packages: Sequence["Package"],
    *,
    gaps: Sequence[dict] | None = None,
) -> set[str]:
    """Return package keys that should still query OSV despite a local DB hit.

    Sparse distro releases (typically EOL) may have packages present in the
    image but near-zero advisory rows in the local cache. A zero-vuln local hit
    is not authoritative for those releases when online OSV is available.
    """
    gap_list = list(gaps) if gaps is not None else detect_release_coverage_gaps(packages)
    if not gap_list:
        return set()
    sparse_releases = {gap["release"] for gap in gap_list if gap.get("release")}
    if not sparse_releases:
        return set()

    keys: set[str] = set()
    for pkg in packages:
        release = _release_key(pkg)
        if release is None:
            continue
        _family, release_key = release
        if release_key in sparse_releases:
            keys.add(package_db_key(pkg))
    return keys


RUNTIME_COVERAGE_UNKNOWN = "runtime_advisory_coverage_unknown"


def runtime_coverage_release(pkg: "Package") -> str:
    """Coverage-warning ``release`` for one runtime component, e.g. ``node:18.20.8``."""
    return f"{pkg.name.lower()}:{pkg.version}"


def package_vulnerability_unassessed(pkg: "Package", coverage_warnings: Sequence[dict]) -> bool:
    """True when no advisory source assessed ``pkg``: its zero findings mean "not scanned", not clean."""
    if _unsupported_rpm_release(pkg) is not None:
        return True
    ecosystem = (pkg.ecosystem or "").lower()
    release = runtime_coverage_release(pkg)
    return any(
        warning.get("reason") == RUNTIME_COVERAGE_UNKNOWN and warning.get("ecosystem") == ecosystem and warning.get("release") == release
        for warning in coverage_warnings
    )

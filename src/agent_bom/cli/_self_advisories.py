"""Published advisories and yanks that affect the running agent-bom.

Two sources, because neither is complete on its own: the project's published
GitHub security advisories (the first place a fix is announced; they reach
OSV and PyPI only once GitHub reviews them) and PyPI's record of the installed
version (OSV advisories plus the yanked flag).
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from rich.markup import escape

from agent_bom.core.settings import env_flag, env_opt

logger = logging.getLogger(__name__)

REPOSITORY_ADVISORIES_URL = "https://api.github.com/repos/koda-ai-studio/agent-bom/security-advisories?state=published&per_page=100"
PYPI_RELEASE_URL = "https://pypi.org/pypi/agent-bom/{version}/json"
FAIL_ENV = "AGENT_BOM_FAIL_ON_VULNERABLE_SELF"
_CACHE_SECONDS = 86400


@dataclass(frozen=True)
class SelfAdvisory:
    id: str
    fixed_in: str | None = None


@dataclass(frozen=True)
class SelfStatus:
    version: str
    advisories: tuple[SelfAdvisory, ...] = field(default_factory=tuple)
    yanked: bool = False

    @property
    def vulnerable(self) -> bool:
        return bool(self.advisories) or self.yanked


def enforcement_requested() -> bool:
    return env_flag(FAIL_ENV)


def _range_contains(version_range: object, version: Version) -> bool:
    if not isinstance(version_range, str):
        return False
    try:
        return SpecifierSet(version_range.replace(" ", "")).contains(version, prereleases=True)
    except InvalidSpecifier:
        logger.debug("Unreadable advisory range %r", version_range)
        return False


def advisories_from_repository(data: object, version: str) -> list[SelfAdvisory]:
    """Published repository advisories whose agent-bom range contains ``version``."""
    if not isinstance(data, list):
        raise ValueError("repository advisories response is not a list")
    running = Version(version)
    found: list[SelfAdvisory] = []
    for advisory in data:
        if not isinstance(advisory, dict) or advisory.get("withdrawn_at") or not isinstance(advisory.get("ghsa_id"), str):
            continue
        for affected in advisory.get("vulnerabilities") or []:
            package = affected.get("package") if isinstance(affected, dict) else None
            if not isinstance(package, dict) or package.get("ecosystem") != "pip" or package.get("name") != "agent-bom":
                continue
            if _range_contains(affected.get("vulnerable_version_range"), running):
                patched = affected.get("patched_versions")
                found.append(SelfAdvisory(advisory["ghsa_id"], patched if isinstance(patched, str) and patched else None))
                break
    return found


def advisories_from_pypi(data: object) -> tuple[list[SelfAdvisory], bool, set[str]]:
    """PyPI's advisories for one release, whether it is yanked, and every id and alias it names."""
    if not isinstance(data, dict) or not isinstance(data.get("info"), dict):
        raise ValueError("PyPI release response has no info")
    found: list[SelfAdvisory] = []
    names: set[str] = set()
    for vuln in data.get("vulnerabilities") or []:
        if not isinstance(vuln, dict) or vuln.get("withdrawn") or not isinstance(vuln.get("id"), str):
            continue
        aliases = [alias for alias in vuln.get("aliases") or [] if isinstance(alias, str)]
        fixed = [value for value in vuln.get("fixed_in") or [] if isinstance(value, str)]
        found.append(SelfAdvisory(vuln["id"], ", ".join(fixed) or None))
        names.update([vuln["id"], *aliases])
    return found, bool(data["info"].get("yanked")), names


def lookup(version: str, *, timeout: float = 5) -> SelfStatus:
    """Ask both sources about ``version``. Raises when either cannot be read."""
    from agent_bom import http_client

    repository = advisories_from_repository(
        http_client.fetch_json(REPOSITORY_ADVISORIES_URL, timeout=timeout, headers={"Accept": "application/vnd.github+json"}),
        version,
    )
    pypi, yanked, pypi_names = advisories_from_pypi(http_client.fetch_json(PYPI_RELEASE_URL.format(version=version), timeout=timeout))
    merged = pypi + [advisory for advisory in repository if advisory.id not in pypi_names]
    return SelfStatus(version, tuple(sorted(merged, key=lambda advisory: advisory.id)), yanked)


def _cache_file() -> Path:
    state_dir = env_opt("AGENT_BOM_STATE_DIR")
    base = Path(state_dir) if state_dir else Path.home() / ".cache" / "agent-bom"
    return base / "self-advisories.json"


def _read_cache(version: str) -> SelfStatus | None:
    path = _cache_file()
    try:
        if time.time() - path.stat().st_mtime >= _CACHE_SECONDS:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("version") != version:
            return None
        advisories = tuple(SelfAdvisory(str(item["id"]), item.get("fixed_in")) for item in data["advisories"])
        return SelfStatus(version, advisories, bool(data["yanked"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _write_cache(status: SelfStatus) -> None:
    path = _cache_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(status)), encoding="utf-8")
    except OSError as exc:
        logger.debug("Could not write %s: %s", path, exc)


def status_for(version: str) -> SelfStatus:
    """The running version's status, from a day-old cache or both sources. Raises when it cannot be determined."""
    parsed = Version(version)
    if parsed.local or parsed.is_devrelease:
        raise ValueError(f"{version} is a local or development build")
    cached = _read_cache(version)
    if cached is not None:
        return cached
    status = lookup(version)
    _write_cache(status)
    return status


def _label(advisory: SelfAdvisory) -> str:
    return f"{advisory.id} (fixed in {advisory.fixed_in})" if advisory.fixed_in else advisory.id


def describe(status: SelfStatus, upgrade_command: str) -> str:
    """Plain-text description for a vulnerable or yanked version."""
    lines = []
    if status.advisories:
        listed = "; ".join(_label(advisory) for advisory in status.advisories)
        lines.append(f"agent-bom {status.version} is affected by published security advisories: {listed}")
    if status.yanked:
        lines.append(f"agent-bom {status.version} was yanked from PyPI")
    lines.append(f"Upgrade: {upgrade_command}")
    return "\n  ".join(lines)


def enforcement_failure(version: str, upgrade_command: str) -> str | None:
    """Why this run must stop under ``AGENT_BOM_FAIL_ON_VULNERABLE_SELF``, or None when it may continue."""
    try:
        status = status_for(version)
    except (InvalidVersion, ValueError):
        return f"{FAIL_ENV} is set but agent-bom {version} is not a published release, so its advisories cannot be checked"
    except Exception as exc:  # noqa: BLE001 - any lookup failure must fail closed
        logger.debug("Self-advisory lookup failed: %s", exc)
        return f"{FAIL_ENV} is set but the advisory lookup for agent-bom {version} failed (GitHub and PyPI must be reachable)"
    return describe(status, upgrade_command) if status.vulnerable else None


def vulnerable_notice(version: str, upgrade_command: str) -> str | None:
    """Rich-markup notice for the background update check; None when clean or unknown."""
    try:
        status = status_for(version)
    except Exception:  # noqa: BLE001 - the notice is best effort
        return None
    if not status.vulnerable:
        return None
    return f"[bold red]Security:[/bold red] {escape(describe(status, upgrade_command))}"

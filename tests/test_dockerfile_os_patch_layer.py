"""Shipped images take distro security fixes at build time, not only at base bumps.

A pinned base digest freezes OS packages. Fixes published after that digest
(for example Alpine ``zlib 1.3.2-r1``) reach a release only through the final
stage's package upgrade, so every shipped runtime stage must keep one.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHIPPED_DOCKERFILES = (
    "Dockerfile",
    "ui/Dockerfile",
    "integrations/glama/Dockerfile",
    "deploy/docker/Dockerfile.collector",
    "deploy/docker/Dockerfile.mcp",
    "deploy/docker/Dockerfile.native-app",
    "deploy/docker/Dockerfile.runtime",
    "deploy/docker/Dockerfile.snowpark",
    "deploy/docker/Dockerfile.public-mcp",
    "deploy/docker/Dockerfile.sse",
)
_UPGRADE = {
    "alpine": re.compile(r"\bapk upgrade --no-cache --available\b"),
    "debian": re.compile(r"\bapt-get (?:-y )?upgrade\b"),
}


def _final_stage(text: str) -> tuple[str, str]:
    stages = re.split(r"(?m)^FROM\s+", text)
    final = stages[-1]
    base = final.split(None, 1)[0]
    family = "alpine" if "alpine" in base else "debian"
    return family, final


@pytest.mark.parametrize("relative", SHIPPED_DOCKERFILES)
def test_final_stage_upgrades_os_packages(relative: str) -> None:
    family, final = _final_stage((ROOT / relative).read_text(encoding="utf-8"))
    assert _UPGRADE[family].search(final), f"{relative}: final {family} stage must upgrade OS packages"


def test_guard_rejects_a_final_stage_without_upgrade() -> None:
    dockerfile = (
        "FROM python:3-alpine AS builder\nRUN apk upgrade --no-cache --available\nFROM python:3-alpine\nRUN apk add --no-cache git\n"
    )
    family, final = _final_stage(dockerfile)
    assert family == "alpine"
    assert not _UPGRADE[family].search(final)


def test_every_shipped_dockerfile_is_covered() -> None:
    tracked = {
        str(path.relative_to(ROOT))
        for pattern in ("Dockerfile", "ui/Dockerfile", "integrations/*/Dockerfile", "deploy/docker/Dockerfile.*")
        for path in ROOT.glob(pattern)
    }
    assert tracked == set(SHIPPED_DOCKERFILES)


def test_sqlite_patch_floor_is_enforced_in_both_python_stages() -> None:
    """An outdated architecture mirror must not yield a successful image."""
    builder, runtime = re.split(r"(?m)^FROM\s+", (ROOT / "Dockerfile").read_text(encoding="utf-8"))[1:]
    floor = "apk info -e 'sqlite-libs>=3.54.1-r1'"
    for stage in (builder, runtime):
        assert floor in stage
        assert stage.index("apk upgrade --no-cache --available") < stage.rindex(floor)
        assert "--allow-untrusted" not in stage
    # The temporary ARM package is verified before installation and never becomes a repository.
    assert 'test "$(apk --print-arch)" = aarch64' in builder
    assert re.search(r"\b[0-9a-f]{64}  \$apk_file", builder)
    assert (
        builder.index("sha256sum -c /tmp/sqlite.sha256")
        < builder.index('apk verify "$apk_file"')
        < builder.index('apk add --no-cache "$apk_file"')
    )
    assert "from=builder,source=/sqlite-patch" in runtime
    assert "/etc/apk/repositories" not in builder + runtime


def test_sqlite_patch_commands_pass_image_build_rules() -> None:
    from agent_bom.iac.dockerfile import scan_dockerfile

    violations = {finding.rule_id for finding in scan_dockerfile(ROOT / "Dockerfile")}
    assert not violations.intersection({"DOCKER-005", "DOCKER-007"})

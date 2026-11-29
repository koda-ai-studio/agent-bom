"""Every shipped compose API service gives the API time to drain before Docker kills it."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = sorted(ROOT.glob("deploy/docker-compose.*.yml"))


def _seconds(value: str) -> int:
    value = str(value).strip()
    if value.endswith("m"):
        return int(value[:-1]) * 60
    return int(value.rstrip("s"))


@pytest.mark.parametrize(
    "path", [p for p in COMPOSE if "api" in (yaml.safe_load(p.read_text()) or {}).get("services", {})], ids=lambda p: p.name
)
def test_api_service_outlasts_the_drain_budget(path: Path) -> None:
    api = yaml.safe_load(path.read_text())["services"]["api"]
    # The API drains for up to 25 s (AGENT_BOM_SHUTDOWN_DRAIN_SECONDS) after in-flight work; Docker's default stop is 10 s.
    assert _seconds(api.get("stop_grace_period", "10s")) >= 60, path.name

"""COMPOSE-012: AI gateways published on every host interface."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_bom.iac.compose import scan_compose


def _scan(tmp_path: Path, image: str, ports: str, extra: str = "") -> list[tuple[str, int]]:
    path = tmp_path / "compose.yaml"
    path.write_text(f"services:\n  gw:\n    image: {image}\n    ports:\n{ports}{extra}")
    return [(f.severity, f.line_number) for f in scan_compose(path) if f.rule_id == "COMPOSE-012"]


@pytest.mark.parametrize(
    "port",
    [
        '      - "4000:4000"\n',
        '      - "0.0.0.0:4000:4000"\n',
        '      - "[::]:4000:4000/tcp"\n',
        '      - "${PORT:-4000}:4000"\n',
        '      - "${BIND:-0.0.0.0}:4000:4000"\n',
        "      - 4000\n",
        "      - target: 4000\n        published: 4000\n",
    ],
)
def test_all_interface_publish_is_flagged(tmp_path: Path, port: str) -> None:
    assert _scan(tmp_path, "ghcr.io/berriai/litellm:main-latest", port) == [("medium", 5)]


@pytest.mark.parametrize(
    "port",
    [
        '      - "127.0.0.1:4000:4000"\n',
        '      - "[::1]:4000:4000"\n',
        '      - "10.0.0.5:4000:4000"\n',
        '      - "${BIND:-127.0.0.1}:4000:4000"\n',
        '      - "${BIND}:4000:4000"\n',
        "      - target: 4000\n        host_ip: 127.0.0.1\n",
    ],
)
def test_restricted_or_unknown_address_is_not_flagged(tmp_path: Path, port: str) -> None:
    assert _scan(tmp_path, "ghcr.io/berriai/litellm:main-latest", port) == []


def test_disabled_sign_in_raises_severity(tmp_path: Path) -> None:
    env = '    environment:\n      WEBUI_AUTH: "False"\n'
    assert _scan(tmp_path, "ghcr.io/open-webui/open-webui:main", '      - "3000:8080"\n', env) == [("high", 5)]


def test_registry_port_and_digest_do_not_hide_the_image(tmp_path: Path) -> None:
    image = "registry.internal:5000/ollama/ollama@sha256:" + "a" * 64
    assert _scan(tmp_path, image, '      - "11434:11434"\n') == [("medium", 5)]


def test_other_images_are_not_flagged(tmp_path: Path) -> None:
    assert _scan(tmp_path, "nginx:1.27", '      - "80:80"\n') == []


def test_unpublished_gateway_is_not_flagged(tmp_path: Path) -> None:
    path = tmp_path / "compose.yaml"
    path.write_text('services:\n  gw:\n    image: ollama/ollama\n    expose: ["11434"]\n')
    assert [f for f in scan_compose(path) if f.rule_id == "COMPOSE-012"] == []

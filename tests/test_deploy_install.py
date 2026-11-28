from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / "scripts" / "deploy" / "install.sh"


def test_deploy_install_script_is_valid_shell() -> None:
    subprocess.run(["bash", "-n", str(INSTALL_SH)], check=True)


def test_deploy_install_script_list_documents_targets() -> None:
    proc = subprocess.run(
        ["bash", str(INSTALL_SH), "list"],
        check=True,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    output = proc.stdout
    for token in ("pilot", "eks", "connect aws", "snowflake", "onboard"):
        assert token in output, f"missing target hint: {token}"


def test_deploy_quickstart_doc_exists() -> None:
    doc = ROOT / "docs" / "DEPLOY_PLATFORM.md"
    text = doc.read_text(encoding="utf-8")
    assert "scripts/deploy/install.sh" in text
    assert "read-only" in text.lower()


def test_deploy_runbook_exists() -> None:
    runbook = ROOT / "deploy" / "RUNBOOK.md"
    text = runbook.read_text(encoding="utf-8")
    assert "Cross-cloud federation" in text
    assert "multicloud-collector-values.yaml" in text


_REQUIRED_SECRETS = (
    "postgres_password",
    "postgres_app_password",
    "postgres_maintenance_password",
    "api_key",
    "audit_hmac_key",
    "browser_session_signing_key",
    "connections_key",
)


def _compose_sandbox(tmp_path: Path, *, secrets: tuple[str, ...]) -> tuple[Path, dict[str, str]]:
    import os
    import stat

    (tmp_path / "deploy" / "secrets").mkdir(parents=True)
    for name in ("docker-compose.fullstack.yml", "docker-compose.platform.yml"):
        (tmp_path / "deploy" / name).write_text("services: {}\n", encoding="utf-8")
    for name in secrets:
        (tmp_path / "deploy" / "secrets" / name).write_text("x" * 64, encoding="utf-8")
    (tmp_path / ".env.example").write_text("LOG_LEVEL=INFO\n", encoding="utf-8")
    # The script runs from its own checkout root, so the sandbox carries a copy.
    (tmp_path / "scripts" / "deploy").mkdir(parents=True)
    (tmp_path / "scripts" / "deploy" / "install.sh").write_text(INSTALL_SH.read_text(encoding="utf-8"), encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
    env = {k: v for k, v in os.environ.items() if not k.endswith("_FILE")}
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    return tmp_path, env


def _install(target: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    script = cwd / "scripts" / "deploy" / "install.sh"
    return subprocess.run(["bash", str(script), target, "--dry-run"], capture_output=True, text=True, cwd=cwd, env=env)


def test_docker_install_fails_before_compose_when_secret_files_are_missing(tmp_path: Path) -> None:
    for target in ("docker", "platform-docker"):
        cwd, env = _compose_sandbox(tmp_path / target, secrets=("postgres_password", "api_key"))
        proc = _install(target, cwd, env)
        assert proc.returncode != 0
        assert "up -d" not in proc.stdout
        missing = {name for name in _REQUIRED_SECRETS if f"deploy/secrets/{name}" in proc.stderr}
        assert missing == set(_REQUIRED_SECRETS) - {"postgres_password", "api_key"}
        assert "deploy/secrets/README.md" in proc.stderr
        assert "hosted_poc_preflight.py --write-secret --skip-compose" in proc.stderr


def test_docker_install_never_tells_users_to_put_passwords_in_env(tmp_path: Path) -> None:
    cwd, env = _compose_sandbox(tmp_path, secrets=_REQUIRED_SECRETS)
    proc = _install("docker", cwd, env)
    assert proc.returncode == 0, proc.stderr
    assert "POSTGRES_PASSWORD" not in proc.stderr
    assert "deploy/secrets/README.md" in proc.stderr
    assert "up -d" in proc.stdout


def test_docker_install_honors_compose_secret_path_overrides(tmp_path: Path) -> None:
    cwd, env = _compose_sandbox(tmp_path, secrets=_REQUIRED_SECRETS[1:])
    elsewhere = tmp_path / "vault" / "pg"
    elsewhere.parent.mkdir()
    elsewhere.write_text("x" * 64, encoding="utf-8")
    env["POSTGRES_PASSWORD_FILE"] = str(elsewhere)
    proc = _install("docker", cwd, env)
    assert proc.returncode == 0, proc.stderr

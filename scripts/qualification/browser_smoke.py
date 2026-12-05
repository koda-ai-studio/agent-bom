"""Browser sign-in smoke for the deploy lane.

Runs ``ui/e2e-deployed`` with Playwright against a deployed UI origin: sign in
the way the deployment documents, see seeded data, reload, sign out. Compose
and the kind Helm lane both serve the UI on one origin whose server-side
proxy forwards ``/v1`` to the API, so the browser only ever talks to the UI.
"""

from __future__ import annotations

import os
import shutil

from common import REPO_ROOT, RESULTS_DIR, LaneResult, run_measured, tail

UI_DIR = REPO_ROOT / "ui"
CONFIG = "playwright.deployed.config.ts"


def smoke_command() -> list[str]:
    return ["npx", "playwright", "test", "--config", CONFIG]


def smoke_env(base_url: str, api_key: str | None, output_dir: str, base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    env.pop("AGENT_BOM_SMOKE_API_KEY", None)
    env.update({"AGENT_BOM_SMOKE_BASE_URL": base_url, "AGENT_BOM_SMOKE_OUTPUT_DIR": output_dir, "CI": env.get("CI", "1")})
    if api_key:
        env["AGENT_BOM_SMOKE_API_KEY"] = api_key
    return env


def run_browser_smoke(result: LaneResult, prefix: str, base_url: str, api_key: str | None = None) -> bool:
    """Run the deployed sign-in spec; one check, with the Playwright tail as its detail."""
    if shutil.which("npx") is None or not (UI_DIR / "node_modules" / "@playwright" / "test").exists():
        return result.check(f"{prefix}_browser_login_smoke", False, "Playwright is not installed: run npm ci in ui/")
    output_dir = str(RESULTS_DIR / "playwright" / prefix)
    run = run_measured(smoke_command(), env=smoke_env(base_url, api_key, output_dir), cwd=UI_DIR, timeout=600)
    result.measurements[f"{prefix}_browser_login_smoke_seconds"] = run.seconds
    output = run.stdout + run.stderr
    # A skipped test is not a pass: exactly the test for this deployment's documented sign-in must run.
    passed = run.returncode == 0 and "1 passed" in output and "failed" not in output
    if api_key:
        output = output.replace(api_key, "[redacted]")
    return result.check(f"{prefix}_browser_login_smoke", passed, f"exit {run.returncode}\n{tail(output, 30)}")

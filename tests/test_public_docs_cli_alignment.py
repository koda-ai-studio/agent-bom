"""Public docs and bundled skills should teach commands that actually work."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from agent_bom.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_registry_docs_disclose_disk_side_scan_mutations() -> None:
    for name in ("DOCKER_HUB_README.md", "PYPI_README.md"):
        text = " ".join((ROOT / "docs/registry" / name).read_text().lower().split())
        assert "temporary cloud resources" in text, name
        assert "read-only by default" in text, name
        assert "snapshot-based cwpp, read-only" not in text, name


def test_registry_production_commands_link_required_secret_bootstrap() -> None:
    for name in ("DOCKER_HUB_README.md", "PYPI_README.md"):
        text = (ROOT / "docs/registry" / name).read_text()
        prerequisite = "#production-externalsecrets-are-a-separate-stage"
        assert prerequisite in text, name
        assert text.index(prerequisite) < text.index("helm upgrade --install"), name


def test_clickhouse_skill_uses_http_endpoint_and_registered_analytics_command() -> None:
    import re
    import shlex
    from urllib.parse import urlsplit

    text = (ROOT / "docs/skills/cspm-aws-benchmark.md").read_text(encoding="utf-8")
    endpoint = re.search(r'export AGENT_BOM_CLICKHOUSE_URL="([^"]+)"', text)
    assert endpoint is not None
    assert urlsplit(endpoint.group(1)).scheme in {"http", "https"}
    assert urlsplit(endpoint.group(1)).username is None
    command = next(line for line in text.splitlines() if line.startswith("agent-bom ") and "analytics" in line)
    result = CliRunner().invoke(main, [*shlex.split(command)[1:], "--help"])
    assert result.exit_code == 0, result.output


PUBLIC_CLI_DOCS = [
    ROOT / "integrations" / "cortex-code" / "SKILL.md",
    ROOT / "integrations" / "openclaw" / "analyze" / "SKILL.md",
    ROOT / "integrations" / "openclaw" / "compliance" / "SKILL.md",
    ROOT / "integrations" / "openclaw" / "scan-infra" / "SKILL.md",
    ROOT / "site-docs" / "features" / "sbom.md",
    ROOT / "site-docs" / "features" / "scanning.md",
    ROOT / "site-docs" / "features" / "policy.md",
    ROOT / "site-docs" / "features" / "compliance.md",
    ROOT / "site-docs" / "features" / "blast-radius.md",
    ROOT / "site-docs" / "getting-started" / "install.md",
    ROOT / "site-docs" / "reference" / "exit-codes.md",
    ROOT / "site-docs" / "architecture" / "agentic-skills-architecture.md",
]


def test_public_docs_do_not_teach_removed_cli_surfaces() -> None:
    combined = "\n".join(path.read_text(encoding="utf-8") for path in PUBLIC_CLI_DOCS)

    removed_or_misleading = [
        "agent-bom generate-sbom",
        "agent-bom cloud snowflake",
        "agent-bom cis-benchmark",
        "agent-bom scan --sbom cyclonedx",
        "agent-bom scan --sbom spdx",
        "agent-bom scan --sbom-input",
    ]
    for command in removed_or_misleading:
        assert command not in combined


def test_readme_promotes_repository_scan_before_the_failing_demo() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    quick_start = readme.split("## Quick start", 1)[1].split("\n## ", 1)[0]

    repository_scan = quick_start.index("agent-bom scan .")
    demo_warning = quick_start.index("Exit `1` is expected")
    demo_scan = quick_start.index("agent-bom scan --demo --offline")

    assert repository_scan < demo_scan < demo_warning
    details = quick_start.index("<details>")
    assert details < demo_scan, "the failing demo and its exit caveat stay out of the two primary paths"


def test_readme_first_scan_output_leads_with_agent_and_mcp_findings() -> None:
    import re

    readme = (ROOT / "docs/FIRST_RUN.md").read_text(encoding="utf-8")
    quick_start = readme.split("### Annotated demo output", 1)[1].split("## 2.", 1)[0]
    output = re.search(r"```text\n(.*?)\n```", quick_start, re.S)
    assert output, "quick start must show real first-scan output"
    text = output.group(1)
    # Same order as the real console output (tests/test_readme_demo_excerpt.py
    # runs the command and checks each excerpt line in order).
    agents = text.index("DISCOVER | Agents")
    cve = text.index("CVE-")
    mcp = text.index("No verified agent identity observed in MCP configuration")
    assert agents < cve < mcp
    assert "Blast:" in text


def test_readme_first_run_explains_blast_radius_and_mcp_evidence() -> None:
    tour = (ROOT / "docs/GALLERY.md").read_text()
    normalized = " ".join(tour.lower().split())
    for marker in ("finding", "source receipts", "graph", "modeled data asset", "owners", "fix", "re-scan", "verify"):
        assert marker in normalized


def test_primary_docker_scan_persists_vulnerability_state() -> None:
    docker_hub = (ROOT / "docs" / "registry" / "DOCKER_HUB_README.md").read_text(encoding="utf-8")

    assert docker_hub.count("-v agentbom-state:/home/abom/.agent-bom") >= 3
    assert "reuses vulnerability and scan state" in docker_hub


def test_connect_sources_do_not_teach_removed_cli_surfaces() -> None:
    # The `connect <provider>` guidance prints a scan command; it must point at a
    # real surface, not a removed/misleading one (e.g. `agent-bom cloud snowflake`,
    # which the cloud group does not register — Snowflake uses `scan --snowflake`).
    from agent_bom.cli._entry_points import _CONNECT_SOURCES

    removed_or_misleading = [
        "agent-bom generate-sbom",
        "agent-bom cloud snowflake",
        "agent-bom cis-benchmark",
    ]
    for source in _CONNECT_SOURCES.values():
        for bad in removed_or_misleading:
            assert bad not in source.scan_command, f"{source.name} teaches removed surface: {source.scan_command}"


def test_documented_primary_commands_are_real_cli_surfaces() -> None:
    runner = CliRunner()
    commands = [
        ["agents", "--help"],
        ["image", "--help"],
        ["sbom", "--help"],
        ["cloud", "aws", "--help"],
        ["graph", "--help"],
        ["validate", "--help"],
        ["db", "status", "--help"],
        ["skills", "scan", "--help"],
        ["findings", "push", "--help"],
        ["fleet", "sync", "--help"],
    ]

    for command in commands:
        result = runner.invoke(main, command)
        assert result.exit_code == 0, f"agent-bom {' '.join(command)} failed:\n{result.output}"


def test_cli_reference_lists_all_visible_root_commands() -> None:
    cli_reference = (ROOT / "site-docs" / "reference" / "cli.md").read_text(encoding="utf-8")
    visible_commands = sorted(name for name, command in main.commands.items() if not getattr(command, "hidden", False))

    missing = [name for name in visible_commands if f"| `{name}` |" not in cli_reference]

    assert missing == []


def test_public_docs_do_not_overclaim_smithery_catalog_liveness() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    smithery_doc = (ROOT / "site-docs/integrations/smithery.md").read_text(encoding="utf-8")
    assert "agent-bom is published in the [Smithery]" not in smithery_doc
    assert "Also on [Glama]" not in readme
    assert "[Smithery migration](site-docs/integrations/smithery.md)" in readme


def test_release_prep_does_not_call_unpublished_version_current() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    docker_hub = (ROOT / "docs" / "registry" / "DOCKER_HUB_README.md").read_text(encoding="utf-8")
    assert "0.98.1` | Current stable" not in docker_hub
    assert "[published release checkout](https://github.com/koda-ai-studio/agent-bom/releases)" in readme
    assert "verify registry availability before pinning" in docker_hub


def test_readme_distinguishes_graph_relationship_provenance() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    tour = (ROOT / "docs/GALLERY.md").read_text()
    normalized = " ".join(tour.lower().split())
    assert "Graph views use observed nodes and relationships" not in readme
    for claim in (
        "source receipts",
        "labeled sample data",
        "modeled infrastructure",
        "a blocked call does not establish that the underlying package was fixed",
    ):
        assert claim in normalized
    assert "[Evidence workflow](ARCHITECTURE.md)" in tour
    workflow = " ".join((ROOT / "docs/ARCHITECTURE.md").read_text().lower().split())
    for boundary in (
        "they do not merge permission-bearing runtime occurrences",
        "observed, inferred, or modeled",
        "a drawn connection alone is not exploit proof",
        "labels, similar names, and mutable image tags never create a cross-source join",
    ):
        assert boundary in workflow
    assert "observed graph evidence" not in readme


def test_release_verification_blocks_on_stale_registry_surfaces() -> None:
    verification = (ROOT / "docs" / "RELEASE_VERIFICATION.md").read_text(encoding="utf-8")

    assert "Registry surface freshness" in verification
    assert "Glama" in verification
    assert "do not mark the release complete" in verification.lower()
    assert "Browser behavioral lock-in" in verification
    assert "this matrix does not claim one browser test per control" in verification


def test_readme_storefront_is_concise_ordered_and_actionable() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    markers = ["## Quick start", "## Screenshots", "## Self-host in your environment", "## Trust and evidence"]
    positions = [readme.index(marker) for marker in markers]
    assert positions == sorted(positions)
    hero = readme[: positions[0]]
    # One lead message: the tagline, one audience line, one command.
    # The headline is bounded to what discovery supports; it never claims every agent.
    headline = (
        '<b>AI supply-chain BOM: <a href="#what-it-covers">supported</a> agents, MCP servers and AI packages, '
        "and what each one can reach.</b>"
    )
    assert headline in hero
    assert "## What it covers" in readme
    assert "every agent" not in hero
    assert "For AppSec, platform and AI teams who run Claude Code, Cursor, Codex or any MCP" in hero
    assert "agent → MCP server → tool" in hero
    assert "tool → package → credential" not in " ".join(hero.split())
    assert "packages and credential references" in hero
    visible = readme.split("## Quick start", 1)[1].split("<details>", 1)[0]
    for marker in (
        "browser-helper",
        "fetch_page_title",
        "BROWSER_SESSION_TOKEN",
        "configured",
        "quickstart --project .",
        "activation.json",
    ):
        assert marker in visible
    assert "local scans need no account" in " ".join(hero.split()).lower()
    assert "https://koda-ai-studio.github.io/agent-bom/demo/" in hero.split("<!-- mcp-name:", 1)[0], "the hero opens the browser demo"
    assert "Try in browser" in hero
    assert "Find vulnerable software behind" not in hero, "the second bold descriptor paragraph was dropped"
    assert hero.count("img.shields.io") <= 5, "the badge rows are capped at five badges"
    assert "docs/GALLERY.md" in hero
    quick_start = readme.split("## Quick start", 1)[1].split("\n## ", 1)[0]
    command = "```bash\nuvx agent-bom scan . -f html -o agent-bom-report.html\n```"
    assert command in quick_start
    assert "docs/images/demo-latest.gif" in quick_start.split("<details>", 1)[0], "the proof visual is visible, not collapsed"
    assert "[Measured matcher proof](site-docs/features/scanning.md#reproducible-matching-evidence)" in readme
    assert "agent-bom db advisory affected CVE-" in readme
    assert "`affected_assets` tool" in readme
    assert "#what-this-scan-does-and-does-not-establish" in quick_start
    ladder = readme.split("## From laptop to team to org", 1)[1].split("\n## ", 1)[0]
    for rung in ("On your laptop", "In your team", "Across your org"):
        assert rung in ladder
    for step in ("claude mcp add agent-bom", "koda-ai-studio/agent-bom@v0", "schedule:", "agent-bom up", "oci://"):
        assert step in ladder
    assert readme.index("## Quick start") < readme.index("## Screenshots") < readme.index("## From laptop to team to org")
    assert "## Why an AI supply-chain BOM" not in readme, "the opener carries the why; no second pitch section"
    assert "agent-bom scan --demo --offline" in quick_start
    assert "Exit `1` is expected" in quick_start
    assert "does not prove" in readme or "do not prove" in readme
    published = (ROOT / "PUBLISHED_VERSION").read_text(encoding="utf-8").strip()
    assert f"uvx --from 'agent-bom[ui]=={published}' agent-bom quickstart --run --open" in quick_start
    assert "skips package-CVE lookup" in quick_start
    assert "zero CVEs is not a clean verdict" in quick_start
    assert "## Open the sample graph" not in readme
    assert "Current source (not yet" not in readme
    assert "## Built for the teams" not in readme
    assert "docs/IMPORTERS.md" in readme


def test_readme_grc_persona_row_links_a_runnable_compliance_workflow() -> None:
    tour = (ROOT / "docs/GALLERY.md").read_text(encoding="utf-8")
    row = next(line for line in tour.splitlines() if line.startswith("| **GRC & audit**"))
    assert "Open **Compliance**" in row
    assert "GALLERY.md#scan-a-repository-before-shipping" in row
    scenario = (ROOT / "docs/GALLERY.md").read_text().split("## Scan a repository before shipping", 1)[1].split("\n## ", 1)[0]
    assert "agent-bom scan . -f json -o scan.json" in scenario
    assert "agent-bom report compliance-narrative scan.json" in scenario
    result = CliRunner().invoke(main, ["report", "compliance-narrative", "--help"])
    assert result.exit_code == 0 and "SCAN_FILE" in result.output


def test_permissions_doc_keeps_network_boundary_scoped() -> None:
    permissions = (ROOT / "docs" / "PERMISSIONS.md").read_text(encoding="utf-8")

    assert "External API Calls (exhaustive list)" not in permissions
    assert "exhaustive list of all outbound URLs" not in permissions
    assert "Zero network calls unless scanning for vulnerabilities" not in permissions
    assert "No hidden telemetry, analytics, or tracking." in permissions
    assert "Explicit Push, Export, and Integration Destinations" in permissions


def test_security_trust_model_scopes_every_write_path_against_code() -> None:
    from agent_bom.cloud.side_scan import SIDESCAN_ENV_VAR
    from agent_bom.rbac import _PERMISSIONS, Role

    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    permissions = (ROOT / "docs" / "PERMISSIONS.md").read_text(encoding="utf-8")
    trust = (ROOT / "docs" / "TRUST.md").read_text(encoding="utf-8")

    assert "agent-bom is a **read-only scanner**" not in security
    assert "Never write to any cloud resource (pure read-only)" not in permissions
    assert "## Trust model and permissions" in security
    assert "SECURITY.md#trust-model-and-permissions" in permissions
    assert "SECURITY.md#trust-model-and-permissions" in trust

    assert f"`{SIDESCAN_ENV_VAR}=1`" in security
    assert _PERMISSIONS["cloud_ambient"] == {Role.ADMIN}
    assert _PERMISSIONS["config"] == {Role.ADMIN}
    assert _PERMISSIONS["policy_write"] == {Role.ADMIN}
    for path in (
        "deploy/terraform/connect-aws-sidescan",
        "deploy/terraform/connect-azure-sidescan",
        "deploy/terraform/connect-gcp-sidescan",
        "scripts/provision/aws_readonly_policy.json",
    ):
        assert path in security
        assert (ROOT / path).exists(), path

    for command, flag in (
        ("agents", "--introspect"),
        ("remediate", "--open-pr"),
        ("runtime configure", "--apply"),
        ("proxy-bootstrap", "--apply"),
        ("mcp introspect", "--all"),
        ("gateway serve", "--allow-insecure-no-auth"),
        ("trust", "--format"),
    ):
        result = CliRunner().invoke(main, [*command.split(), "--help"])
        assert result.exit_code == 0 and flag in result.output, command
        assert f"agent-bom {command}" in security or f"`{flag}`" in security, command


def test_mcp_server_instructions_do_not_overclaim_read_only_surface() -> None:
    factory = (ROOT / "src" / "agent_bom" / "mcp_server_factory.py").read_text(encoding="utf-8")

    assert "Read-only, agentless, no credentials required." not in factory
    assert "Scanner and posture tools are read-only" in factory
    assert "write actions require an authenticated operator token" in factory
    assert "operator_role is audit metadata" in factory


def test_no_shipped_docstring_carries_an_issue_reference() -> None:
    """Issue references belong in commit messages, not in shipped source.

    `agent-bom graph --help` printed "Closes #292." to every user, because the
    tracker reference lived in the command's docstring and Click renders
    docstrings as help text. The same pattern sat in module docstrings that ship
    inside the wheel.
    """
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    pattern = re.compile(r"\b(?:Closes|Fixes|Resolves|Refs?)\s+#\d+", re.IGNORECASE)

    offenders: list[str] = []
    for path in sorted((root / "src" / "agent_bom").rglob("*.py")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if pattern.search(line):
                offenders.append(f"{path.relative_to(root)}:{lineno}: {line.strip()}")
    assert not offenders, "tracker references in shipped source:\n" + "\n".join(offenders)


def test_public_docs_make_no_unverifiable_adoption_claim() -> None:
    """No shipped doc may assert an install/download/user count.

    CONTRIBUTING.md opened with "agent-bom has 7,000+ monthly installs" — a
    number nothing in this repo can derive or check, sitting in the first line a
    prospective contributor reads. Registry download stats move constantly and
    are not reproducible from a checkout, so the honest options are to cite the
    live source or to make no claim; a hardcoded figure is neither, and an
    unverifiable adoption number in a security tool is a trust problem rather
    than a marketing one.
    """
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    surfaces = [
        root / "README.md",
        root / "docs" / "registry" / "PYPI_README.md",
        root / "docs" / "registry" / "DOCKER_HUB_README.md",
        root / "CONTRIBUTING.md",
        *sorted((root / "docs").rglob("*.md")),
        *sorted((root / "site-docs").rglob("*.md")),
    ]
    pattern = re.compile(r"\b\d[\d,]*\+?\s*(?:monthly\s+)?(?:installs|downloads|active users|stars)\b", re.IGNORECASE)

    offenders: list[str] = []
    for path in surfaces:
        if not path.exists():
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if pattern.search(line):
                offenders.append(f"{path.relative_to(root)}:{lineno}: {line.strip()}")
    assert not offenders, "unverifiable adoption claim(s) in shipped docs:\n" + "\n".join(offenders)


def test_cloud_inventory_examples_use_synthetic_account_boundaries() -> None:
    """Keep copyable inventories usable without embedding a customer's account."""
    import json
    import re
    from urllib.parse import urlsplit

    for path in (ROOT / "examples").glob("*-inventory.json"):
        text = path.read_text(encoding="utf-8")
        inventory = json.loads(text)
        for account in re.findall(r"arn:aws(?:-[a-z]+)?:[^:]*:[^:]*:([^:]+):", text):
            assert account == "123456789012", f"{path.name}: use the documented sample AWS account"
        for agent in inventory["agents"]:
            for server in agent.get("mcp_servers", []):
                account = server.get("env", {}).get("SNOWFLAKE_ACCOUNT")
                if account is not None:
                    assert account == "EXAMPLE_ORG-EXAMPLE_ACCOUNT", f"{path.name}: use the sample Snowflake account"
                    assert urlsplit(agent["config_path"]).netloc == account
                host = urlsplit(server.get("url", "")).hostname or ""
                assert not host.endswith((".snowflakecomputing.com", ".supabase.co", ".cloud.databricks.com")), (
                    f"{path.name}: sample cloud endpoints must use a reserved .invalid hostname"
                )


def test_snowflake_environment_example_uses_an_account_placeholder_not_a_hostname() -> None:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "\nSNOWFLAKE_ACCOUNT=ORG-ACCOUNT\n" in text

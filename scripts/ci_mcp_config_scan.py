"""Scan changed MCP projects once each and expose only counts and exit codes."""

import os
import subprocess
import sys
from pathlib import Path

_CONFIGS = {"mcp.json", ".mcp.json", "compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}


def projects(raw: bytes) -> tuple[list[Path], int]:
    """Parse git diff --no-renames --name-status -z against the checked-out merge."""
    fields = raw.split(b"\0")
    if fields.pop() or len(fields) % 2:
        raise ValueError("Incomplete diff")
    directories = set()
    deleted = 0
    for status, name in zip(fields[::2], fields[1::2]):
        path = Path(os.fsdecode(name))
        if path.name not in _CONFIGS:
            continue
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Invalid config path")
        if status == b"D":
            deleted += 1
            continue
        absolute = Path.cwd() / path
        if status not in (b"A", b"M", b"T") or not absolute.is_file() or absolute.resolve() != absolute:
            raise ValueError("Missing or linked configuration")
        directories.add(absolute.parent)
    return sorted(directories), deleted


def scan(directories: list[Path], deleted: int) -> int:
    """Treat any nonzero exit, including an incomplete assessment, as a failed check."""
    summary = [f"Changed configuration directories: {len(directories)}. Removed configurations: {deleted}."]
    failed = False
    for index, directory in enumerate(directories, 1):
        # Reports and error streams can contain PR-controlled text and configuration.
        result = subprocess.run(
            [sys.executable, "-m", "agent_bom", "scan", "--quiet", "--format", "json", "--project", str(directory)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=600,
        )
        summary.append(f"- Project {index} returned exit code {result.returncode}.")
        failed |= result.returncode != 0
    if failed:
        summary.append("A scan failed or returned a policy violation. Reproduce locally with `agent-bom scan --project DIRECTORY`.")
    report = "\n".join(summary)
    print(report)
    if output := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(output).open("a", encoding="utf-8") as stream:
            print(report, file=stream)
    return int(failed)


def main() -> int:
    try:
        diff = subprocess.check_output(
            ["git", "diff", "--no-renames", "--name-status", "-z", os.environ["BASE_SHA"], os.environ["GITHUB_SHA"], "--"],
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
        return scan(*projects(diff))
    except (ValueError, OSError, subprocess.SubprocessError):
        print("::error::Unable to resolve or scan all changed MCP configurations.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

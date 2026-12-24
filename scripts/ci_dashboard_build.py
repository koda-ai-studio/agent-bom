"""Share only Next standalone runtime and static chunks inside one read-only run."""

import os
import re
import shutil
import sys
from pathlib import Path

_MANIFESTS = ("build-manifest.json", "react-loadable-manifest.json")
_PARTS = ("standalone", "static")


def _validate(root: Path, sha: str) -> None:
    if not re.fullmatch("[a-f0-9]{40}", sha) or root.is_symlink():
        raise ValueError("Missing dashboard revision or invalid root")
    if not all(
        (root / name).is_file()
        for name in ("standalone/server.js", "standalone/.next/BUILD_ID", *(f"standalone/.next/{name}" for name in _MANIFESTS))
    ):
        raise ValueError("Missing standalone output")
    if not any((root / "static/chunks").glob("*.js")):
        raise ValueError("Missing dashboard chunks")
    for name in _PARTS:
        directory = root / name
        if directory.is_symlink():
            raise ValueError("Linked build root")
        for item in directory.rglob("*"):
            filename = item.name.lower()
            if item.is_symlink() or not (item.is_file() or item.is_dir()):
                raise ValueError("Unsupported dashboard file type")
            if filename.startswith(".env") or filename in {".npmrc", ".git", ".netrc", ".ssh", ".aws", ".pypirc"}:
                raise ValueError("Private configuration in dashboard output")


def stage(root: Path, bundle: Path, sha: str) -> None:
    _validate(root, sha)
    bundle.mkdir()
    for name in _PARTS:
        shutil.copytree(root / name, bundle / name, symlinks=True)
    (bundle / "revision").write_text(sha, encoding="ascii")


def restore(bundle: Path, root: Path, sha: str) -> None:
    _validate(bundle, sha)
    revision = bundle / "revision"
    if revision.is_symlink() or revision.read_text(encoding="ascii") != sha:
        raise ValueError("Dashboard artifact does not match this checkout")
    if root.is_symlink():
        raise ValueError("Linked destination")
    root.mkdir(exist_ok=True)
    for name in _PARTS:
        shutil.copytree(bundle / name, root / name, symlinks=True)
    # Freshness and lazy-loading checks consume the standalone manifests at
    # the top level. Both files must come from this build.
    for name in _MANIFESTS:
        with (root / name).open("xb") as output:
            output.write((root / "standalone/.next" / name).read_bytes())


if __name__ == "__main__":
    build = Path("ui/.next")
    staging = Path(os.environ["RUNNER_TEMP"]) / "dashboard-build"
    if sys.argv[1:] == ["stage"]:
        stage(build, staging, os.environ["GITHUB_SHA"])
    elif sys.argv[1:] == ["restore"]:
        restore(staging, build, os.environ["GITHUB_SHA"])
    else:
        raise SystemExit("Specify stage or restore")

"""Exercise the real build driver with a stand-in for the container toolchain."""

import os
import subprocess
from pathlib import Path

import pytest

BUILD = Path(__file__).resolve().parents[1] / ".clusterfuzzlite/build.sh"


def _run(tmp_path: Path, mode: str, count: int) -> subprocess.CompletedProcess[str]:
    targets = tmp_path / "agent-bom/.clusterfuzzlite/fuzz"
    targets.mkdir(parents=True)
    for index in range(count):
        (targets / f"fuzz_{index}.py").touch()
    # A dangling /usr/bin/true symlink on Alpine lets PATH find the real pip.
    bootstrap = tmp_path / "python3"
    bootstrap.write_text('#!/bin/sh\necho "$*" >> "$OUT/bootstrap.log"\n')
    bootstrap.chmod(0o700)
    compiler = tmp_path / "compile_python_fuzzer"
    compiler.write_text("""#!/bin/bash
set -eu
name=$(basename "$1" .py)
test -f "$1" && test "$2 $3" = "--collect-data agent_bom" || exit 2
echo "$SRC $PWD" > "$OUT/$name.log"
if [[ "$name" == fuzz_1 ]]; then
  case "$MODE" in
    fail) exit 1 ;;
    incomplete) exit 0 ;;
  esac
fi
echo binary > "$OUT/$name.pkg"
echo wrapper > "$OUT/$name"
chmod +x "$OUT/$name"
""")
    compiler.chmod(0o700)
    env = dict(os.environ, SRC=str(tmp_path), OUT=str(tmp_path), SANITIZER="address", MODE=mode, PATH=f"{tmp_path}:{os.environ['PATH']}")
    env.pop("ENABLE_PYSECSAN", None)
    result = subprocess.run(["bash", str(BUILD)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=20)
    assert (tmp_path / "bootstrap.log").read_text().splitlines() == [
        f"-m pip install --require-hashes -r {tmp_path}/agent-bom/.clusterfuzzlite/requirements.txt",
        "-m pip install .",
    ], result.stderr
    return result


def test_fuzz_packaging_isolates_workspaces(tmp_path: Path) -> None:
    result = _run(tmp_path, "ok", 5)
    assert result.returncode == 0, result.stderr
    roots = [(tmp_path / f"fuzz_{index}.log").read_text().split() for index in range(5)]
    assert len({root for root, _ in roots}) == len({cwd for _, cwd in roots}) == 5
    assert all(not Path(root).exists() for root, _ in roots)


@pytest.mark.parametrize(("mode", "count"), [("fail", 4), ("incomplete", 4), ("empty", 0)])
def test_fuzz_packaging_rejects_missing_targets(tmp_path: Path, mode: str, count: int) -> None:
    assert _run(tmp_path, mode, count).returncode != 0
    assert len(list(tmp_path.glob("fuzz_*.log"))) == count

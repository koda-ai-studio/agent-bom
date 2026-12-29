#!/bin/bash
set -euo pipefail
# ClusterFuzzLite build script for agent-bom.
#
# Installs atheris and agent-bom, then copies fuzz targets to $OUT.
# Runs inside the ClusterFuzzLite Docker container (Ubuntu + Python 3.11+).

# Step 1: Install hash-pinned build bootstrap dependencies.
python3 -m pip install --require-hashes -r "$SRC/agent-bom/.clusterfuzzlite/requirements.txt"
# Step 2: Install agent-bom with deps (local build — cannot hash-pin)
python3 -m pip install .

shopt -s nullglob
targets=("$SRC"/agent-bom/.clusterfuzzlite/fuzz/fuzz_*.py)
(( ${#targets[@]} )) || { echo "No fuzz targets found" >&2; exit 1; }

# Instrumented builds modify sources or share global coverage artifacts.
if [[ ${SANITIZER:-} != address || ${ENABLE_PYSECSAN:-} == YES ]]; then
  for fuzzer in "${targets[@]}"; do
    compile_python_fuzzer "$fuzzer" --collect-data agent_bom
  done
  exit 0
fi

package_target() (
  # The OSS-Fuzz helper deletes $SRC/pyfuzzworkdir before every invocation.
  local work name
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  cd "$work"
  export SRC="$work" PYINSTALLER_CONFIG_DIR="$work/cache"
  name=${1##*/}
  name=${name%.py}
  compile_python_fuzzer "$1" --collect-data agent_bom
  [[ -x "$OUT/$name" && -s "$OUT/$name" && -s "$OUT/$name.pkg" ]]
)

# Bound memory even as the target set grows. Reap every worker on failure.
failed=0
for ((i=0; i<${#targets[@]}; i+=4)); do
  pids=()
  for fuzzer in "${targets[@]:i:4}"; do
    package_target "$fuzzer" &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || failed=1
  done
done
exit "$failed"

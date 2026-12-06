"""Walk a project for crypto use: source calls, certificates and keys, crypto libraries.

The walk reuses the secret scanner's traversal: the same pruned directories
(vendored trees, worktrees, ``tests``/``fixtures``), the same ``.gitignore`` /
``.agentbomignore`` rules, and a file budget that records a warning when hit
so an incomplete inventory is never reported as complete. Nothing is executed
and nothing leaves the machine.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from agent_bom.cbom.js_source import detect_js_crypto
from agent_bom.cbom.key_material import detect_key_material, is_key_material_candidate
from agent_bom.cbom.key_references import KEY_LOAD_MARKER, KeyReference, python_key_references, resolve_key_references
from agent_bom.cbom.libraries import library_inventory
from agent_bom.cbom.models import CryptoAsset, CryptoScanResult
from agent_bom.cbom.python_source import detect_python_crypto
from agent_bom.scanners.repo_ignore import RepositoryIgnore
from agent_bom.secret_scanner import _SKIP_DIRS as SECRET_SCAN_SKIP_DIRS
from agent_bom.traversal import iter_discovery_files

logger = logging.getLogger(__name__)

MAX_SOURCE_BYTES = 1024 * 1024
MAX_FILES = 10_000
MAX_ASSETS = 5_000
MAX_KEY_FILES = 2_000
_PY = frozenset({".py"})
_JS = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript"}
_JS |= {".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx"}
# A file without any of these bytes cannot hold a call the detectors match.
_PY_MARKERS = (b"cryptography", b"hashlib", b"Crypto", b"ssl", b"oqs")
_JS_MARKERS = (b"crypto", b"forge", b"@noble")


def scan_crypto(project_path: str | Path, *, packages: Optional[list[Any]] = None) -> CryptoScanResult:
    """Return the crypto inventory for *project_path* and the given resolved packages."""
    root = Path(project_path)
    result = CryptoScanResult(root=str(root))
    result.libraries = library_inventory(list(packages or []))
    if not root.is_dir():
        result.warnings.append(f"{root.name or root} is not a directory")
        return result

    def on_error(_exc: OSError) -> None:
        if "Directory traversal incomplete" not in " ".join(result.warnings):
            result.warnings.append("Directory traversal incomplete; one or more paths could not be read")

    def on_limit(limit: int) -> None:
        result.warnings.append(f"Crypto scan stopped at {limit} discovered files")

    key_files = 0
    references: list[KeyReference] = []
    for path in iter_discovery_files(
        root,
        extra_skip_dirs=SECRET_SCAN_SKIP_DIRS,
        max_files=MAX_FILES,
        on_error=on_error,
        on_limit=on_limit,
        ignore=RepositoryIgnore.for_root(root),
    ):
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        if is_key_material_candidate(path):
            key_files += 1
            if key_files > MAX_KEY_FILES:
                if key_files == MAX_KEY_FILES + 1:
                    result.warnings.append(f"Certificate/key files beyond {MAX_KEY_FILES} were not read")
                continue
            assets, unsupported = detect_key_material(path, rel)
            result.unsupported.extend(unsupported)
        elif suffix in _PY or suffix in _JS:
            assets = _scan_source(path, rel, suffix, result, references)
        else:
            continue
        result.files_scanned += 1
        if not _extend_bounded(result, assets):
            break
    if len(result.assets) < MAX_ASSETS:
        _extend_bounded(result, resolve_key_references(references, result.assets))
    return result


def _scan_source(path: Path, rel: str, suffix: str, result: CryptoScanResult, references: list[KeyReference]) -> list[CryptoAsset]:
    try:
        if path.stat().st_size > MAX_SOURCE_BYTES:
            result.unsupported.append({"file": rel, "format": "source", "reason": "file exceeds size limit"})
            return []
        data = path.read_bytes()
    except OSError:
        return []
    markers = _PY_MARKERS if suffix in _PY else _JS_MARKERS
    if not any(marker in data for marker in markers):
        return []
    text = data.decode("utf-8", errors="replace")
    if suffix in _PY:
        if KEY_LOAD_MARKER in data:
            references.extend(python_key_references(text, rel))
        return detect_python_crypto(text, rel)
    return detect_js_crypto(text, rel, language=_JS[suffix])


def _extend_bounded(result: CryptoScanResult, assets: list[CryptoAsset]) -> bool:
    room = MAX_ASSETS - len(result.assets)
    result.assets.extend(assets[:room])
    if len(assets) > room:
        result.warnings.append(f"Crypto inventory stopped at {MAX_ASSETS} assets")
        return False
    return True

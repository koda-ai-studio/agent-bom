"""Key and certificate loads in Python source, resolved to key files already decoded in the same scan.

A ``serialization.load_pem_private_key(...)`` call names no algorithm; the key
file it reads does. When the data argument is read from a path written in the
file (a literal, or a name bound exactly once to a literal), the reference is
resolved against the source file's directory and then the scan root. The call
site then inherits the algorithm the key-file decoder already recorded, which
for a private key is only the PKCS#8 ``AlgorithmIdentifier`` or the PEM label:
no key is ever loaded here. A path that is computed, absolute, missing,
unreadable or outside the root yields nothing rather than a guess.
"""

from __future__ import annotations

import ast
import posixpath
from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Optional

from agent_bom.cbom.classify import classify
from agent_bom.cbom.models import CryptoAsset
from agent_bom.cbom.python_source import _CG, _arg, _Detector, _import_aliases, _str

KEY_LOAD_MARKER = b"load_"
MAX_ASSETS_PER_KEY_FILE = 8
_SERIALIZATION_LOADERS = frozenset(
    {
        "load_pem_private_key",
        "load_pem_public_key",
        "load_der_private_key",
        "load_der_public_key",
        "load_ssh_private_key",
        "load_ssh_public_key",
    }
)
_X509_LOADERS = frozenset({"cryptography.x509.load_pem_x509_certificate", "cryptography.x509.load_der_x509_certificate"})
_KEY_FILE_LANGUAGES = frozenset({"pem", "der", "ssh"})
_READS = frozenset({"read", "read_bytes", "read_text"})


@dataclass(frozen=True)
class KeyReference:
    file: str
    line: int
    api: str
    path: str


def _is_loader(name: str) -> bool:
    if name in _X509_LOADERS:
        return True
    module, _, attr = name.rpartition(".")
    return module == _CG + "serialization" and attr in _SERIALIZATION_LOADERS


class _Bindings:
    """Names bound exactly once in the file, by assignment or ``with ... as``; anything rebound is unknown."""

    def __init__(self, tree: ast.Module) -> None:
        values: dict[str, list[ast.AST]] = defaultdict(list)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                values[node.targets[0].id].append(node.value)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                values[node.target.id].append(node.value)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name):
                        values[item.optional_vars.id].append(item.context_expr)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                values[node.name].append(node)
            elif isinstance(node, ast.arg):
                values[node.arg].append(node)
        self.values = values
        self.path_names = _pathlib_names(tree) - set(values)

    def value(self, node: Optional[ast.AST]) -> Optional[ast.AST]:
        if isinstance(node, ast.Name):
            bound = self.values.get(node.id, [])
            return bound[0] if len(bound) == 1 else None
        return node

    def text(self, node: Optional[ast.AST]) -> Optional[str]:
        return _str(self.value(node))


def _pathlib_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "pathlib" and node.level == 0:
            names.update(alias.asname or alias.name for alias in node.names if alias.name == "Path")
        elif isinstance(node, ast.Import):
            names.update(f"{alias.asname or 'pathlib'}.Path" for alias in node.names if alias.name == "pathlib")
    return names


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return ""


def _opened_path(node: Optional[ast.AST], bindings: _Bindings, attr: str) -> Optional[str]:
    """The literal path of ``open(P)`` (for ``read``) or ``Path(P)`` (for ``read_bytes``/``read_text``)."""
    source = bindings.value(node)
    if not isinstance(source, ast.Call) or not source.args:
        return None
    name = _dotted_name(source.func)
    if attr == "read" and name == "open" and "open" not in bindings.values:
        return bindings.text(source.args[0])
    if attr != "read" and name in bindings.path_names:
        return bindings.text(source.args[0])
    return None


def _data_path(node: Optional[ast.AST], bindings: _Bindings) -> Optional[str]:
    data = bindings.value(node)
    if not isinstance(data, ast.Call) or not isinstance(data.func, ast.Attribute) or data.func.attr not in _READS:
        return None
    return _opened_path(data.func.value, bindings, data.func.attr)


def python_key_references(source: str, file: str) -> list[KeyReference]:
    """Key and certificate loads in one Python file whose data comes from a literal path."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    detector = _Detector(file, _import_aliases(tree))
    if not detector.aliases:
        return []
    bindings = _Bindings(tree)
    references: list[KeyReference] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = detector.resolve(node.func)
        if not name or not _is_loader(name):
            continue
        path = _data_path(_arg(node, 0, "data"), bindings)
        if path:
            references.append(KeyReference(file=file, line=node.lineno, api=name, path=path))
    return references


def _in_root(path: str) -> Optional[str]:
    if not path or path.startswith("/") or "\\" in path or ":" in path:
        return None
    normalized = posixpath.normpath(path)
    return None if normalized == ".." or normalized.startswith("../") else normalized


def resolve_key_references(references: list[KeyReference], assets: list[CryptoAsset]) -> list[CryptoAsset]:
    """One classified asset per call site and decoded key in the referenced file; unresolvable references yield none."""
    decoded: dict[str, list[CryptoAsset]] = defaultdict(list)
    for asset in assets:
        if asset.language in _KEY_FILE_LANGUAGES and asset.readable and asset.algorithm != "unknown":
            decoded[asset.file].append(asset)
    resolved: list[CryptoAsset] = []
    for ref in references:
        candidates = (_in_root(posixpath.join(posixpath.dirname(ref.file), ref.path)), _in_root(ref.path))
        key_file = next((path for path in candidates if path and path in decoded), None)
        if key_file is None:
            continue
        for key in decoded[key_file][:MAX_ASSETS_PER_KEY_FILE]:
            use = replace(
                key,
                asset_type="algorithm",
                file=ref.file,
                line=ref.line,
                api=ref.api,
                language="python",
                library="cryptography",
                certificate=None,
                classification="",
                reasons=[],
                key_file=key_file,
            )
            resolved.append(classify(use))
    return resolved

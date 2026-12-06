"""Key-load resolution stays conservative: only literal paths inside the scanned tree, never a loaded key."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_bom.cbom.key_references import python_key_references
from agent_bom.cbom.scanner import scan_crypto
from tests.cbom_key_fixtures import key_bytes

HEAD = "from pathlib import Path\nfrom cryptography.hazmat.primitives import serialization\n"


def _paths(body: str) -> list[str]:
    return [ref.path for ref in python_key_references(HEAD + body, "app/svc.py")]


def test_literal_constant_with_and_path_forms_resolve() -> None:
    body = (
        'KEY = "k.pem"\n'
        "serialization.load_pem_private_key(open(KEY).read(), None)\n"
        'serialization.load_pem_public_key(Path("p.pem").read_bytes())\n'
        'with open("w.pem", "rb") as fh:\n'
        "    serialization.load_pem_private_key(fh.read(), None)\n"
    )
    assert _paths(body) == ["k.pem", "p.pem", "w.pem"]


@pytest.mark.parametrize(
    "body",
    [
        'KEY = "a.pem"\nKEY = "b.pem"\nserialization.load_pem_private_key(open(KEY).read(), None)\n',
        'def open(p):\n    return p\nserialization.load_pem_private_key(open("k.pem").read(), None)\n',
        'serialization.load_pem_private_key(open("k" + ".pem").read(), None)\n',
        'serialization.load_pem_private_key(open(f"{1}.pem").read(), None)\n',
        'def load(blob=open("k.pem").read()):\n    return serialization.load_pem_private_key(blob, None)\n',
        'import os\nserialization.load_pem_private_key(open(os.environ["KEY"]).read(), None)\n',
    ],
)
def test_ambiguous_or_computed_paths_never_resolve(body: str) -> None:
    assert _paths(body) == []


def test_path_needs_a_pathlib_import() -> None:
    source = 'from cryptography.hazmat.primitives import serialization\nserialization.load_pem_public_key(Path("p.pem").read_bytes())\n'
    assert python_key_references(source, "svc.py") == []


def test_a_local_lookalike_loader_is_ignored() -> None:
    assert (
        python_key_references('def load_pem_private_key(d, p):\n    return d\nload_pem_private_key(open("k.pem").read(), None)\n', "svc.py")
        == []
    )


def test_scan_never_loads_a_private_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.hazmat.primitives import serialization

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("a private key was loaded")

    for name in ("load_pem_private_key", "load_der_private_key", "load_ssh_private_key"):
        monkeypatch.setattr(serialization, name, refuse)
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "signer.pem").write_bytes(key_bytes("ed25519-private"))
    (tmp_path / "svc.py").write_text(HEAD + 'serialization.load_pem_private_key(open("keys/signer.pem", "rb").read(), None)\n')
    uses = [asset for asset in scan_crypto(tmp_path).assets if asset.key_file]
    assert [(use.file, use.line, use.algorithm, use.key_file) for use in uses] == [("svc.py", 3, "Ed25519", "keys/signer.pem")]


def test_parent_relative_paths_inside_the_root_resolve(tmp_path: Path) -> None:
    (tmp_path / "keys").mkdir()
    (tmp_path / "app").mkdir()
    (tmp_path / "keys" / "v.pub.pem").write_bytes(key_bytes("rsa3072-public"))
    (tmp_path / "app" / "svc.py").write_text(HEAD + 'serialization.load_pem_public_key(open("../keys/v.pub.pem", "rb").read())\n')
    uses = [asset for asset in scan_crypto(tmp_path).assets if asset.key_file]
    assert [(use.file, use.algorithm, use.key_size, use.key_file) for use in uses] == [("app/svc.py", "RSA", 3072, "keys/v.pub.pem")]

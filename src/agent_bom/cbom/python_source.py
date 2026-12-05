"""Python crypto API detection with the standard-library ``ast`` parser.

Only calls whose head name resolves through an ``import`` to a known crypto
module are considered, so a local ``def md5()`` or ``class RSA`` is never
mistaken for the library. Values are read only when they are literals in the
call: a key size held in a variable is reported as unknown, never guessed.

Covered: ``cryptography`` (hazmat), ``hashlib``, ``ssl``, PyCryptodome
(``Crypto``) and PyCryptodomex (``Cryptodome``), and liboqs (``oqs``).
"""

from __future__ import annotations

import ast
import re
from typing import Optional

from agent_bom.cbom.classify import classify, mark_protocol_mandated
from agent_bom.cbom.models import CryptoAsset

_CG = "cryptography.hazmat.primitives."
_EC_CURVES = {
    "SECP256R1": "P-256",
    "SECP384R1": "P-384",
    "SECP521R1": "P-521",
    "SECP224R1": "P-224",
    "SECP192R1": "P-192",
    "SECP256K1": "secp256k1",
    "BrainpoolP256R1": "brainpoolP256r1",
    "BrainpoolP384R1": "brainpoolP384r1",
    "BrainpoolP512R1": "brainpoolP512r1",
}
_HASHES = {
    "MD5": "MD5",
    "MD4": "MD4",
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
    "BLAKE2b": "BLAKE2b",
    "BLAKE2s": "BLAKE2s",
}
_HASHLIB = {name.lower(): value for name, value in _HASHES.items()} | {"sha3_256": "SHA3-256", "blake2b": "BLAKE2b"}
_CG_CIPHERS = {
    "AES": "AES",
    "AES128": "AES",
    "AES256": "AES",
    "TripleDES": "3DES",
    "ARC4": "RC4",
    "ChaCha20": "ChaCha20",
    "Camellia": "Camellia",
}
_CG_MODES = {"ECB": "ecb", "CBC": "cbc", "GCM": "gcm", "CTR": "ctr", "CFB": "cfb", "OFB": "ofb", "XTS": "other"}
_PYCRYPTO_CIPHERS = {"AES": "AES", "DES": "DES", "DES3": "3DES", "ARC4": "RC4", "ChaCha20": "ChaCha20", "Blowfish": "Blowfish"}
_PYCRYPTO_MODES = {"MODE_ECB": "ecb", "MODE_CBC": "cbc", "MODE_GCM": "gcm", "MODE_CTR": "ctr", "MODE_CFB": "cfb", "MODE_OFB": "ofb"}
_SSL_PROTOCOLS = {
    "PROTOCOL_SSLv2": "SSLv2",
    "PROTOCOL_SSLv3": "SSLv3",
    "PROTOCOL_TLSv1": "TLSv1.0",
    "PROTOCOL_TLSv1_1": "TLSv1.1",
    "TLSVersion.SSLv3": "SSLv3",
    "TLSVersion.TLSv1": "TLSv1.0",
    "TLSVersion.TLSv1_1": "TLSv1.1",
}
_PQ_NAME = re.compile(r"(ML-KEM|ML-DSA|SLH-DSA|Kyber|Dilithium|SPHINCS\+?)[-_]?([A-Za-z0-9_-]*)", re.IGNORECASE)
_PQ_FAMILY = {"ml-kem": "ML-KEM", "kyber": "ML-KEM", "ml-dsa": "ML-DSA", "dilithium": "ML-DSA", "slh-dsa": "SLH-DSA", "sphincs": "SLH-DSA"}


def detect_python_crypto(source: str, file: str) -> list[CryptoAsset]:
    """Return classified crypto uses in one Python file, each with its line."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    detector = _Detector(file, _import_aliases(tree))
    if not detector.aliases:
        return []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and id(node) not in detector.consumed:
            detector.visit_call(node)
        elif isinstance(node, ast.Assign):
            detector.visit_assign(node)
    mark_protocol_mandated(detector.assets, source)
    return [classify(asset) for asset in sorted(detector.assets, key=lambda a: (a.line or 0, a.algorithm))]


_CRYPTO_ROOTS = ("cryptography", "hashlib", "ssl", "Crypto", "Cryptodome", "oqs")


def _import_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in _CRYPTO_ROOTS:
                    aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            if node.module.split(".")[0] in _CRYPTO_ROOTS:
                for alias in node.names:
                    if alias.name != "*":
                        aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _dotted(node: ast.AST) -> Optional[str]:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _int(node: Optional[ast.AST]) -> Optional[int]:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_constant_bytes(node: Optional[ast.AST]) -> bool:
    """A bytes literal, or a bytes literal repeated by a constant (``b"\\0" * 16``)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        return (
            _is_constant_bytes(node.left)
            and isinstance(node.right, ast.Constant)
            or (_is_constant_bytes(node.right) and isinstance(node.left, ast.Constant))
        )
    return False


def _arg(call: ast.Call, index: int, keyword: str) -> Optional[ast.AST]:
    for kw in call.keywords:
        if kw.arg == keyword:
            return kw.value
    return call.args[index] if len(call.args) > index else None


def _library_for(name: str) -> Optional[str]:
    root = name.split(".")[0]
    return {"cryptography": "cryptography", "Crypto": "pycryptodome", "Cryptodome": "pycryptodomex", "oqs": "liboqs-python"}.get(root)


class _Detector:
    def __init__(self, file: str, aliases: dict[str, str]) -> None:
        self.file = file
        self.aliases = aliases
        self.assets: list[CryptoAsset] = []
        self.consumed: set[int] = set()

    def resolve(self, node: ast.AST) -> Optional[str]:
        dotted = _dotted(node)
        if not dotted:
            return None
        head, _, rest = dotted.partition(".")
        target = self.aliases.get(head)
        if target is None:
            return None
        name = f"{target}.{rest}" if rest else target
        return "Crypto." + name[len("Cryptodome.") :] if name.startswith("Cryptodome.") else name

    def add(self, node: ast.AST, api: str, algorithm: str, primitive: str, **fields: object) -> CryptoAsset:
        library = fields.pop("library", None) or _library_for(api)
        asset = CryptoAsset(
            asset_type=str(fields.pop("asset_type", "algorithm")),
            algorithm=algorithm,
            primitive=primitive,
            file=self.file,
            line=getattr(node, "lineno", None),
            api=api,
            language="python",
            library=library if isinstance(library, str) else None,
            **fields,  # type: ignore[arg-type]
        )
        self.assets.append(asset)
        return asset

    def visit_assign(self, node: ast.Assign) -> None:
        if not any(isinstance(t, ast.Attribute) and t.attr == "minimum_version" for t in node.targets):
            return
        name = self.resolve(node.value) or ""
        protocol = _SSL_PROTOCOLS.get(name.removeprefix("ssl."))
        if protocol:
            self.add(node, name, protocol, "other", asset_type="protocol")

    def visit_call(self, call: ast.Call) -> None:
        if isinstance(call.func, ast.Name) and call.func.id == "isinstance" and len(call.args) == 2:
            self._isinstance(call)
            return
        name = self.resolve(call.func)
        if not name:
            return
        if name.startswith(_CG):
            self._cryptography(call, name, name[len(_CG) :])
        elif name.startswith("hashlib."):
            self._hashlib(call, name)
        elif name.startswith("Crypto."):
            self._pycryptodome(call, name)
        elif name in {"ssl.SSLContext", "ssl.wrap_socket"}:
            proto = self.resolve(_arg(call, 0, "protocol") or ast.Constant(None)) or ""
            protocol = _SSL_PROTOCOLS.get(proto.removeprefix("ssl."))
            if protocol:
                self.add(call, name, protocol, "other", asset_type="protocol")
        elif name in {"oqs.KeyEncapsulation", "oqs.Signature"}:
            self._pq_by_name(call, name, _str(_arg(call, 0, "alg_name")) or "")

    def _cryptography(self, call: ast.Call, name: str, short: str) -> None:
        module, _, attr = short.rpartition(".")
        if short == "asymmetric.rsa.generate_private_key":
            self.add(call, name, "RSA", "pke", key_size=_int(_arg(call, 1, "key_size")))
        elif short in {"asymmetric.dsa.generate_private_key", "asymmetric.dsa.generate_parameters"}:
            self.add(call, name, "DSA", "signature", key_size=_int(_arg(call, 0, "key_size")))
        elif short == "asymmetric.dh.generate_parameters":
            self.add(call, name, "DH", "key-agree", key_size=_int(_arg(call, 1, "key_size")))
        elif short == "asymmetric.ec.generate_private_key":
            self.add(call, name, "ECDSA", "signature", curve=self._curve(_arg(call, 0, "curve")))
        elif short == "asymmetric.ec.ECDH":
            self.add(call, name, "ECDH", "key-agree")
        elif short == "asymmetric.ec.ECDSA":
            self.add(call, name, "ECDSA", "signature")
        elif module.startswith("asymmetric.") and attr in {"generate", "from_private_bytes", "from_public_bytes"}:
            self._keypair_class(call, name, module)
        elif short in {"asymmetric.padding.OAEP", "asymmetric.padding.PKCS1v15", "asymmetric.padding.PSS"}:
            self.add(
                call,
                name,
                "RSA",
                "signature" if attr == "PSS" else "pke",
                padding={"OAEP": "oaep", "PKCS1v15": "pkcs1v15", "PSS": "other"}[attr],
            )
        elif module == "hashes" and attr in _HASHES:
            self.add(call, name, _HASHES[attr], "hash")
        elif short == "ciphers.Cipher":
            self._cg_cipher(call, name)
        elif module == "ciphers.algorithms" and attr in _CG_CIPHERS:
            self.add(call, name, _CG_CIPHERS[attr], "stream-cipher" if attr in {"ARC4", "ChaCha20"} else "block-cipher")
        elif module == "ciphers.modes" and attr in _CG_MODES:
            # A mode built outside ``Cipher(...)``: the cipher is unknown here, so
            # only a weakness the mode itself proves is worth an inventory row.
            static_iv = _is_constant_bytes(_arg(call, 0, "initialization_vector"))
            if _CG_MODES[attr] == "ecb" or static_iv:
                self.add(call, name, "block-cipher", "block-cipher", mode=_CG_MODES[attr], static_iv=static_iv)

    def _keypair_class(self, call: ast.Call, name: str, module: str) -> None:
        key_type = _key_class(module.rpartition(".")[2])
        if key_type:
            algorithm, primitive, parameter_set = key_type
            self.add(call, name, algorithm, primitive, parameter_set=parameter_set)

    def _isinstance(self, call: ast.Call) -> None:
        """``isinstance(key, Ed25519PrivateKey)`` shows which algorithm a loaded key must be."""
        if "isinstance" in self.aliases:
            return
        target = call.args[1]
        for element in target.elts if isinstance(target, ast.Tuple) else [target]:
            name = self.resolve(element) or ""
            if not name.startswith(_CG + "asymmetric."):
                continue
            key_type = _key_class(name.rpartition(".")[2])
            if key_type:
                algorithm, primitive, parameter_set = key_type
                self.add(call, name, algorithm, primitive, parameter_set=parameter_set)

    def _cg_cipher(self, call: ast.Call, name: str) -> None:
        algorithm_node, mode_node = _arg(call, 0, "algorithm"), _arg(call, 1, "mode")
        algorithm_name = self.resolve(algorithm_node.func) if isinstance(algorithm_node, ast.Call) else None
        mode_name = self.resolve(mode_node.func) if isinstance(mode_node, ast.Call) else None
        if not algorithm_name or not algorithm_name.startswith(_CG + "ciphers.algorithms."):
            return
        cipher = _CG_CIPHERS.get(algorithm_name.rpartition(".")[2])
        if not cipher:
            return
        self.consumed.update({id(algorithm_node), id(mode_node)})
        mode = _CG_MODES.get(mode_name.rpartition(".")[2]) if mode_name else None
        static_iv = isinstance(mode_node, ast.Call) and _is_constant_bytes(_arg(mode_node, 0, "initialization_vector"))
        self.add(call, name, cipher, "block-cipher", mode=mode, static_iv=bool(static_iv))

    def _curve(self, node: Optional[ast.AST]) -> Optional[str]:
        target = node.func if isinstance(node, ast.Call) else node
        resolved = self.resolve(target) if target is not None else None
        return _EC_CURVES.get(resolved.rpartition(".")[2]) if resolved else None

    def _hashlib(self, call: ast.Call, name: str) -> None:
        attr = name.removeprefix("hashlib.")
        algorithm = _str(_arg(call, 0, "name")) if attr == "new" else attr
        family = _HASHLIB.get((algorithm or "").lower().replace("-", ""))
        if not family:
            return
        use = next((kw.value for kw in call.keywords if kw.arg == "usedforsecurity"), None)
        non_security = isinstance(use, ast.Constant) and use.value is False
        self.add(call, name, family, "hash", non_security_use=non_security)

    def _pycryptodome(self, call: ast.Call, name: str) -> None:
        parts = name.split(".")
        if len(parts) < 4:
            return
        package, module, func = parts[1], parts[2], parts[3]
        if package == "PublicKey" and module in {"MLKEM", "MLDSA", "SLHDSA", "Hybrid"}:
            self._pq_by_name(call, name, _str(_arg(call, 0, "name")) or module, hybrid=module == "Hybrid")
        elif package == "PublicKey" and func == "generate" and module in {"RSA", "DSA"}:
            self.add(call, name, module, "pke" if module == "RSA" else "signature", key_size=_int(_arg(call, 0, "bits")))
        elif package == "PublicKey" and func == "generate" and module == "ECC":
            curve = _str(_arg(call, 0, "curve"))
            self.add(call, name, "ECDSA", "signature", curve=_normalize_curve(curve))
        elif package == "Cipher" and func == "new" and module in _PYCRYPTO_CIPHERS:
            mode_name = self.resolve(_arg(call, 1, "mode") or ast.Constant(None)) or ""
            mode = _PYCRYPTO_MODES.get(mode_name.rpartition(".")[2])
            iv = _arg(call, 2, "iv") or next((kw.value for kw in call.keywords if kw.arg == "nonce"), None)
            primitive = "stream-cipher" if module in {"ARC4", "ChaCha20"} else "block-cipher"
            self.add(call, name, _PYCRYPTO_CIPHERS[module], primitive, mode=mode, static_iv=_is_constant_bytes(iv))
        elif package == "Cipher" and func == "new" and module in {"PKCS1_OAEP", "PKCS1_v1_5"}:
            self.add(call, name, "RSA", "pke", padding="oaep" if module == "PKCS1_OAEP" else "pkcs1v15")
        elif package == "Signature" and func == "new" and module in {"pkcs1_15", "pss"}:
            self.add(call, name, "RSA", "signature", padding="pkcs1v15" if module == "pkcs1_15" else "other")
        elif package == "Hash" and func == "new" and module in _HASHES:
            self.add(call, name, _HASHES[module], "hash")

    def _pq_by_name(self, call: ast.Call, name: str, text: str, *, hybrid: bool = False) -> None:
        match = _PQ_NAME.search(text)
        if not match:
            if not hybrid:
                return
            self.add(call, name, "ML-KEM+classical", "kem")
            return
        family = _PQ_FAMILY[match.group(1).lower().rstrip("+")]
        param = re.sub(r"[^0-9A-Za-z]", "", match.group(2)) or None
        algorithm = f"{family}+classical" if hybrid else family
        self.add(call, name, algorithm, "kem" if family == "ML-KEM" else "signature", parameter_set=param)


_KEY_CLASSES = {
    "Ed25519": ("Ed25519", "signature"),
    "Ed448": ("Ed448", "signature"),
    "X25519": ("X25519", "key-agree"),
    "X448": ("X448", "key-agree"),
    "RSA": ("RSA", "pke"),
    "DSA": ("DSA", "signature"),
    "DH": ("DH", "key-agree"),
    "EllipticCurve": ("ECDSA", "signature"),
}


def _key_class(cls: str) -> Optional[tuple[str, str, Optional[str]]]:
    """(algorithm, primitive, parameter set) for a ``cryptography`` key class name such as ``MLDSA65PublicKey``."""
    match = re.fullmatch(r"(MLKEM|MLDSA)(\d+)(?:Private|Public)Key", cls)
    if match:
        family = "ML-KEM" if match.group(1) == "MLKEM" else "ML-DSA"
        return family, "kem" if family == "ML-KEM" else "signature", match.group(2)
    match = re.fullmatch(r"(Ed25519|Ed448|X25519|X448|RSA|DSA|DH|EllipticCurve)(?:Private|Public)Key", cls)
    if match:
        algorithm, primitive = _KEY_CLASSES[match.group(1)]
        return algorithm, primitive, None
    return None


def _normalize_curve(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    text = value.strip()
    aliases = {"p256": "P-256", "prime256v1": "P-256", "secp256r1": "P-256", "nistp256": "P-256"}
    aliases |= {"p384": "P-384", "secp384r1": "P-384", "nistp384": "P-384", "p521": "P-521", "secp521r1": "P-521", "nistp521": "P-521"}
    aliases |= {"ed25519": "Ed25519", "curve25519": "Curve25519", "secp256k1": "secp256k1"}
    return aliases.get(text.lower().replace("-", ""), text)

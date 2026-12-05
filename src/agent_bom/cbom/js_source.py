"""JS/TS crypto API detection on the tree-sitter parser the AST engine already ships.

A Node ``crypto``, ``node-forge`` or ``@noble`` call counts only when its head
name is bound by an ``import`` or ``require`` of that module, so a local
function called ``createHash`` is not a finding. WebCrypto is reached through
the ``crypto.subtle`` global, which needs no import. Algorithm names, key
sizes, curves and IVs are read only from literals in the call.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from tree_sitter import Parser

from agent_bom.ast.js_ts.engine import _language_for_hint
from agent_bom.cbom.classify import classify, mark_protocol_mandated
from agent_bom.cbom.models import CryptoAsset

_NODE_HASHES = {"md5": "MD5", "md4": "MD4", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384"}
_NODE_HASHES |= {"sha512": "SHA-512", "sha3-256": "SHA3-256", "sha3-512": "SHA3-512", "ripemd160": "RIPEMD-160"}
_WEB_HASHES = {"SHA-1": "SHA-1", "SHA-256": "SHA-256", "SHA-384": "SHA-384", "SHA-512": "SHA-512"}
_CURVES = {"prime256v1": "P-256", "secp256r1": "P-256", "p-256": "P-256", "p256": "P-256", "secp384r1": "P-384", "p-384": "P-384"}
_CURVES |= {"p384": "P-384", "secp521r1": "P-521", "p-521": "P-521", "p521": "P-521", "secp256k1": "secp256k1"}
_MODP_BITS = {"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048, "modp15": 3072, "modp16": 4096, "modp17": 6144, "modp18": 8192}
_KEYPAIR_TYPES = {
    "rsa": ("RSA", "pke"),
    "rsa-pss": ("RSA", "signature"),
    "dsa": ("DSA", "signature"),
    "ec": ("ECDSA", "signature"),
    "ed25519": ("Ed25519", "signature"),
    "ed448": ("Ed448", "signature"),
    "x25519": ("X25519", "key-agree"),
    "x448": ("X448", "key-agree"),
    "dh": ("DH", "key-agree"),
}
_WEB_ALGORITHMS = {
    "RSA-OAEP": ("RSA", "pke", "oaep"),
    "RSASSA-PKCS1-v1_5": ("RSA", "signature", "pkcs1v15"),
    "RSA-PSS": ("RSA", "signature", "other"),
    "ECDSA": ("ECDSA", "signature", None),
    "ECDH": ("ECDH", "key-agree", None),
    "Ed25519": ("Ed25519", "signature", None),
    "Ed448": ("Ed448", "signature", None),
    "X25519": ("X25519", "key-agree", None),
    "X448": ("X448", "key-agree", None),
}
_SUBTLE_ALGORITHM_ARG = {"generateKey": 0, "digest": 0, "sign": 0, "verify": 0, "encrypt": 0, "decrypt": 0, "deriveKey": 0, "deriveBits": 0}
_SUBTLE_ALGORITHM_ARG["importKey"] = 2
_PQ_TEXT = re.compile(r"(ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa)[-_]?(\w*)", re.IGNORECASE)
_PQ_FAMILY = {"mlkem": ("ML-KEM", "kem"), "mldsa": ("ML-DSA", "signature"), "slhdsa": ("SLH-DSA", "signature")}
_CIPHER_SPEC = re.compile(r"^(aes|des-ede3|des-ede|3des|des|rc4|bf|chacha20)(?:-(\d+))?(?:-(ecb|cbc|gcm|ctr|cfb|ofb|ccm))?", re.IGNORECASE)
_SIMPLE_CALLEE = re.compile(r"^[\w$]+(?:\.[\w$]+)*$")
_SUBTLE = re.compile(r"(?:^|\.)crypto\.subtle\.(\w+)$")
_NOBLE_CURVES = {"ed25519": "Ed25519", "x25519": "X25519", "ed448": "Ed448", "x448": "X448", "secp256k1": "ECDSA", "p256": "ECDSA"}
_NOBLE_CURVES |= {"p384": "ECDSA", "p521": "ECDSA"}


def detect_js_crypto(source: str, file: str, *, language: str = "javascript") -> list[CryptoAsset]:
    """Return classified crypto uses in one JS/TS file, each with its line."""
    try:
        tree = Parser(_language_for_hint(language)).parse(source.encode("utf-8", errors="replace"))
    except (RuntimeError, ValueError, TypeError):  # grammar unavailable or rejected input: report nothing, never guess
        return []
    data = source.encode("utf-8", errors="replace")
    detector = _Detector(file, language if language in {"javascript", "typescript"} else "typescript", data)
    detector.collect_imports(tree.root_node)
    for node in _iter(tree.root_node):
        if node.type == "call_expression":
            detector.visit_call(node)
    mark_protocol_mandated(detector.assets, source)
    return [classify(asset) for asset in sorted(detector.assets, key=lambda a: (a.line or 0, a.algorithm))]


def _iter(root: Any):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


class _Detector:
    def __init__(self, file: str, language: str, data: bytes) -> None:
        self.file = file
        self.language = language
        self.data = data
        self.bindings: dict[str, str] = {}
        self.assets: list[CryptoAsset] = []

    def text(self, node: Any) -> str:
        return self.data[node.start_byte : node.end_byte].decode("utf-8", errors="replace") if node is not None else ""

    def string(self, node: Any) -> Optional[str]:
        if node is None or node.type not in {"string", "template_string"}:
            return None
        if node.type == "template_string" and any(c.type == "template_substitution" for c in node.named_children):
            return None
        return self.text(node)[1:-1]

    def number(self, node: Any) -> Optional[int]:
        if node is None or node.type != "number":
            return None
        try:
            return int(self.text(node).replace("_", ""), 0)
        except ValueError:
            return None

    def obj(self, node: Any) -> dict[str, Any]:
        if node is None or node.type != "object":
            return {}
        out: dict[str, Any] = {}
        for pair in node.named_children:
            if pair.type == "pair":
                key = self.text(pair.child_by_field_name("key")).strip("'\"")
                out[key] = pair.child_by_field_name("value")
        return out

    # -- imports -----------------------------------------------------------------
    def collect_imports(self, root: Any) -> None:
        for node in _iter(root):
            if node.type == "import_statement":
                self._import_statement(node)
            elif node.type == "variable_declarator":
                self._require(node)

    def _import_statement(self, node: Any) -> None:
        module = self.string(node.child_by_field_name("source"))
        if module is None:
            return
        module = _normalize_module(module)
        for child in _iter(node):
            if child.type == "import_specifier":
                imported = self.text(child.child_by_field_name("name"))
                local = self.text(child.child_by_field_name("alias")) or imported
                self.bindings[local] = f"{module}:{imported}"
            elif child.type == "namespace_import":
                ident = next((c for c in child.named_children if c.type == "identifier"), None)
                if ident is not None:
                    self.bindings[self.text(ident)] = f"{module}:"
            elif child.type == "import_clause":
                ident = next((c for c in child.named_children if c.type == "identifier"), None)
                if ident is not None:
                    self.bindings[self.text(ident)] = f"{module}:"

    def _require(self, node: Any) -> None:
        value = node.child_by_field_name("value")
        if value is None or value.type != "call_expression" or self.text(value.child_by_field_name("function")) != "require":
            return
        args = value.child_by_field_name("arguments")
        module = self.string(args.named_children[0]) if args is not None and args.named_children else None
        if module is None:
            return
        module = _normalize_module(module)
        target = node.child_by_field_name("name")
        if target is not None and target.type == "identifier":
            self.bindings[self.text(target)] = f"{module}:"
        elif target is not None and target.type == "object_pattern":
            for child in target.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    self.bindings[self.text(child)] = f"{module}:{self.text(child)}"
                elif child.type == "pair_pattern":
                    key, val = child.child_by_field_name("key"), child.child_by_field_name("value")
                    self.bindings[self.text(val)] = f"{module}:{self.text(key)}"

    def resolve(self, callee: str) -> Optional[tuple[str, str]]:
        head, _, rest = callee.partition(".")
        binding = self.bindings.get(head)
        if binding is None:
            return None
        module, _, exported = binding.partition(":")
        path = ".".join(part for part in (exported, rest) if part)
        return module, path

    # -- calls -------------------------------------------------------------------
    def add(self, node: Any, api: str, algorithm: str, primitive: str, **fields: Any) -> None:
        self.assets.append(
            CryptoAsset(
                asset_type="algorithm",
                algorithm=algorithm,
                primitive=primitive,
                file=self.file,
                line=int(node.start_point[0]) + 1,
                api=api,
                language=self.language,
                **fields,
            )
        )

    def visit_call(self, node: Any) -> None:
        callee = self.text(node.child_by_field_name("function"))
        if not _SIMPLE_CALLEE.match(callee):
            return
        args_node = node.child_by_field_name("arguments")
        args = [c for c in args_node.named_children if c.type != "comment"] if args_node is not None else []
        subtle = _SUBTLE.search(callee)
        if subtle:
            self._subtle(node, callee, subtle.group(1), args)
            return
        resolved = self.resolve(callee)
        if resolved is None:
            return
        module, path = resolved
        if module == "crypto":
            self._node_crypto(node, path, args)
        elif module == "node-forge":
            self._forge(node, path, args)
        elif module.startswith("@noble/post-quantum"):
            self._noble_pq(node, module, path)
        elif module.startswith("@noble/curves"):
            name = path.split(".")[0].lower()
            if name in _NOBLE_CURVES:
                algorithm = _NOBLE_CURVES[name]
                curve = {"secp256k1": "secp256k1", "p256": "P-256", "p384": "P-384", "p521": "P-521"}.get(name)
                self.add(
                    node,
                    f"{module}:{path}",
                    algorithm,
                    "key-agree" if algorithm.startswith("X") else "signature",
                    curve=curve,
                    library="@noble/curves",
                )

    def _node_crypto(self, node: Any, path: str, args: list[Any]) -> None:
        func = path.rpartition(".")[2]
        api = f"crypto.{func}"
        first = self.string(args[0]) if args else None
        if func == "createHash" and first and first.lower() in _NODE_HASHES:
            self.add(node, api, _NODE_HASHES[first.lower()], "hash")
        elif func in {"createCipheriv", "createDecipheriv", "createCipher", "createDecipher"} and first:
            iv = args[2] if len(args) > 2 and func.endswith("iv") else None
            self._cipher_spec(node, api, first, static_iv=self._constant_buffer(iv))
        elif func in {"generateKeyPair", "generateKeyPairSync"} and first:
            self._keypair(node, api, first.lower(), self.obj(args[1]) if len(args) > 1 else {})
        elif func in {"createSign", "createVerify", "sign", "verify"} and first and re.search(r"sha1\b|md5", first, re.I):
            self.add(node, api, "SHA-1" if "sha1" in first.lower() else "MD5", "signature")
        elif func == "createECDH":
            self.add(node, api, "ECDH", "key-agree", curve=_CURVES.get((first or "").lower(), first))
        elif func in {"getDiffieHellman", "createDiffieHellmanGroup"}:
            self.add(node, api, "DH", "key-agree", key_size=_MODP_BITS.get((first or "").lower()))
        elif func == "createDiffieHellman":
            self.add(node, api, "DH", "key-agree", key_size=self.number(args[0]) if args else None)
        elif func in {"publicEncrypt", "privateDecrypt"}:
            padding = self.text(self.obj(args[0]).get("padding")) if args else ""
            pad = "oaep" if "OAEP" in padding else "pkcs1v15" if "PKCS1_PADDING" in padding else None
            self.add(node, api, "RSA", "pke", padding=pad)

    def _keypair(self, node: Any, api: str, kind: str, options: dict[str, Any]) -> None:
        pq = _PQ_TEXT.fullmatch(kind)
        if pq:
            family, primitive = _PQ_FAMILY[re.sub(r"[-_]", "", pq.group(1).lower())]
            self.add(node, api, family, primitive, parameter_set=pq.group(2) or None)
            return
        if kind not in _KEYPAIR_TYPES:
            return
        algorithm, primitive = _KEYPAIR_TYPES[kind]
        size = self.number(options.get("modulusLength")) or self.number(options.get("primeLength"))
        if kind == "dh" and size is None:
            size = _MODP_BITS.get((self.string(options.get("group")) or "").lower())
        curve = self.string(options.get("namedCurve"))
        self.add(node, api, algorithm, primitive, key_size=size, curve=_CURVES.get((curve or "").lower(), curve))

    def _cipher_spec(self, node: Any, api: str, spec: str, *, static_iv: bool, library: Optional[str] = None) -> None:
        match = _CIPHER_SPEC.match(spec.strip())
        if not match:
            return
        family = match.group(1).lower()
        algorithm = {"aes": "AES", "des": "DES", "des-ede3": "3DES", "des-ede": "3DES", "3des": "3DES", "rc4": "RC4", "bf": "Blowfish"}.get(
            family, "ChaCha20"
        )
        mode = (match.group(3) or "").lower() or None
        key_size = int(match.group(2)) if match.group(2) and algorithm == "AES" else None
        primitive = "stream-cipher" if algorithm in {"RC4", "ChaCha20"} else "block-cipher"
        self.add(node, api, algorithm, primitive, mode=mode, key_size=key_size, static_iv=static_iv, library=library)

    def _constant_buffer(self, node: Any) -> bool:
        """An IV that is the same on every run: a literal, or a zero/literal-filled buffer."""
        if node is None:
            return False
        if node.type in {"string", "array"}:
            return node.type == "array" or self.string(node) is not None
        if node.type in {"call_expression", "new_expression"}:
            callee = self.text(node.child_by_field_name("function") or node.child_by_field_name("constructor"))
            args_node = node.child_by_field_name("arguments")
            args = args_node.named_children if args_node is not None else []
            if callee in {"Buffer.alloc", "Uint8Array", "new Uint8Array"} and args and args[0].type == "number" and len(args) < 3:
                return True
            if callee == "Buffer.from" and args and (self.string(args[0]) is not None or args[0].type == "array"):
                return True
        return False

    def _subtle(self, node: Any, callee: str, method: str, args: list[Any]) -> None:
        index = _SUBTLE_ALGORITHM_ARG.get(method)
        if index is None or len(args) <= index:
            return
        spec = args[index]
        api = f"crypto.subtle.{method}"
        name = self.string(spec)
        options = self.obj(spec)
        if name is None:
            name = self.string(options.get("name"))
        if not name:
            return
        if name in _WEB_HASHES:
            self.add(node, api, _WEB_HASHES[name], "hash", library="webcrypto")
        elif name in _WEB_ALGORITHMS:
            algorithm, primitive, padding = _WEB_ALGORITHMS[name]
            curve = self.string(options.get("namedCurve"))
            size = self.number(options.get("modulusLength"))
            self.add(
                node,
                api,
                algorithm,
                primitive,
                padding=padding,
                curve=_CURVES.get((curve or "").lower(), curve),
                key_size=size,
                library="webcrypto",
            )
            if (self.string(options.get("hash")) or "").upper() == "SHA-1":
                self.add(node, api, "SHA-1", "signature", library="webcrypto")
        elif name.upper().startswith("AES-"):
            mode = name.upper().split("-", 1)[1].lower()
            size = self.number(options.get("length"))
            self.add(
                node,
                api,
                "AES",
                "block-cipher",
                mode=mode if mode != "kw" else "other",
                key_size=size,
                static_iv=self._constant_buffer(options.get("iv") or options.get("counter")),
                library="webcrypto",
            )
        elif _PQ_TEXT.fullmatch(name):
            pq = _PQ_TEXT.fullmatch(name)
            assert pq is not None
            family, primitive = _PQ_FAMILY[re.sub(r"[-_]", "", pq.group(1).lower())]
            self.add(node, api, family, primitive, parameter_set=pq.group(2) or None, library="webcrypto")

    def _forge(self, node: Any, path: str, args: list[Any]) -> None:
        api = f"node-forge.{path}"
        first = args[0] if args else None
        if path in {"pki.rsa.generateKeyPair"}:
            size = self.number(first) or self.number(self.obj(first).get("bits"))
            self.add(node, api, "RSA", "pke", key_size=size, library="node-forge")
        elif path == "pki.ed25519.generateKeyPair":
            self.add(node, api, "Ed25519", "signature", library="node-forge")
        elif re.fullmatch(r"md\.(md5|sha1|sha256|sha384|sha512)\.create", path):
            name = path.split(".")[1]
            self.add(node, api, _NODE_HASHES[name], "hash", library="node-forge")
        elif path in {"cipher.createCipher", "cipher.createDecipher"} and self.string(first):
            self._cipher_spec(node, api, str(self.string(first)), static_iv=False, library="node-forge")

    def _noble_pq(self, node: Any, module: str, path: str) -> None:
        name = path.split(".")[0].lower()
        pq = _PQ_TEXT.search(name)
        if not pq:
            return
        family, primitive = _PQ_FAMILY[re.sub(r"[-_]", "", pq.group(1).lower())]
        params = re.match(r"\d+[a-z]*", pq.group(2) or "")
        classical = re.search(r"x25519|x448|p256|p384|p521|ed25519|ed448", name)
        if classical:
            algorithm = f"{family}+{classical.group(0).upper()}"
        else:
            algorithm = f"{family}+classical" if "hybrid" in module else family
        self.add(
            node, f"{module}:{path}", algorithm, primitive, parameter_set=params.group(0) if params else None, library="@noble/post-quantum"
        )


def _normalize_module(module: str) -> str:
    module = module.strip()
    if module.startswith("node:"):
        module = module[5:]
    return "crypto" if module in {"crypto", "crypto/webcrypto"} else module

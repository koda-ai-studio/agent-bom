"""Source-level crypto detection: algorithm, key size, mode, padding, with file:line evidence."""

from __future__ import annotations

import pytest

from agent_bom.cbom.classify import HYBRID, PQ_READY, QUANTUM_VULNERABLE, WEAK_NOW
from agent_bom.cbom.js_source import detect_js_crypto
from agent_bom.cbom.python_source import detect_python_crypto


def _by_line(assets):
    return {asset.line: asset for asset in assets}


def test_python_cryptography_rsa_key_size_and_line():
    src = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
        "big = rsa.generate_private_key(65537, 3072)\n"
    )
    assets = _by_line(detect_python_crypto(src, "app/keys.py"))
    assert assets[2].algorithm == "RSA" and assets[2].key_size == 1024
    assert assets[2].classification == WEAK_NOW
    assert assets[2].file == "app/keys.py"
    assert assets[3].key_size == 3072 and assets[3].classification == QUANTUM_VULNERABLE


def test_python_hashlib_security_and_non_security_use():
    src = (
        "import hashlib\n"
        "a = hashlib.md5(data)\n"
        "b = hashlib.md5(data, usedforsecurity=False)\n"
        "c = hashlib.sha256(data)\n"
        "d = hashlib.new('sha1', data)\n"
        "from hashlib import sha1 as s1\n"
        "e = s1(data)\n"
    )
    assets = _by_line(detect_python_crypto(src, "h.py"))
    assert assets[2].algorithm == "MD5" and assets[2].classification == WEAK_NOW
    assert assets[3].classification not in {WEAK_NOW, QUANTUM_VULNERABLE}
    assert assets[4].algorithm == "SHA-256" and assets[4].classification not in {WEAK_NOW, QUANTUM_VULNERABLE}
    assert assets[5].algorithm == "SHA-1" and assets[5].classification == WEAK_NOW
    assert assets[7].algorithm == "SHA-1" and assets[7].classification == WEAK_NOW


def test_python_cryptography_ec_dh_ed25519_ecb_static_iv_and_pq():
    src = (
        "from cryptography.hazmat.primitives.asymmetric import ec, dh, ed25519, x25519, mlkem, mldsa\n"
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "k = ec.generate_private_key(ec.SECP256R1())\n"
        "p = dh.generate_parameters(generator=2, key_size=2048)\n"
        "s = ed25519.Ed25519PrivateKey.generate()\n"
        "x = x25519.X25519PrivateKey.generate()\n"
        "c = Cipher(algorithms.AES(key), modes.ECB())\n"
        "d = Cipher(algorithms.AES(key), modes.CBC(b'0000000000000000'))\n"
        "t = Cipher(algorithms.TripleDES(key), modes.CBC(iv))\n"
        "m = mlkem.MLKEM768PrivateKey.generate()\n"
        "g = mldsa.MLDSA65PrivateKey.generate()\n"
    )
    assets = detect_python_crypto(src, "c.py")
    by = {(a.line, a.algorithm): a for a in assets}
    assert by[(3, "ECDSA")].curve == "P-256" and by[(3, "ECDSA")].classification == QUANTUM_VULNERABLE
    assert by[(4, "DH")].key_size == 2048 and by[(4, "DH")].classification == QUANTUM_VULNERABLE
    assert by[(5, "Ed25519")].classification == QUANTUM_VULNERABLE
    assert by[(6, "X25519")].classification == QUANTUM_VULNERABLE
    assert by[(7, "AES")].mode == "ecb" and by[(7, "AES")].classification == WEAK_NOW
    assert by[(8, "AES")].static_iv is True and by[(8, "AES")].classification == WEAK_NOW
    assert by[(9, "3DES")].classification == WEAK_NOW
    assert by[(10, "ML-KEM")].parameter_set == "768" and by[(10, "ML-KEM")].classification == PQ_READY
    assert by[(11, "ML-DSA")].parameter_set == "65" and by[(11, "ML-DSA")].classification == PQ_READY


def test_python_pycryptodome_and_ssl():
    src = (
        "from Crypto.PublicKey import RSA, ECC\n"
        "from Crypto.Cipher import AES, DES\n"
        "from Crypto.Hash import MD5\n"
        "import ssl\n"
        "k = RSA.generate(2048)\n"
        "e = ECC.generate(curve='P-384')\n"
        "c = AES.new(key, AES.MODE_ECB)\n"
        "d = DES.new(key, DES.MODE_CBC, iv=iv)\n"
        "h = MD5.new()\n"
        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
        "ok = AES.new(key, AES.MODE_GCM)\n"
    )
    assets = _by_line(detect_python_crypto(src, "p.py"))
    assert assets[5].algorithm == "RSA" and assets[5].key_size == 2048 and assets[5].classification == QUANTUM_VULNERABLE
    assert assets[6].algorithm == "ECDSA" and assets[6].curve == "P-384"
    assert assets[7].mode == "ecb" and assets[7].classification == WEAK_NOW
    assert assets[8].algorithm == "DES" and assets[8].classification == WEAK_NOW
    assert assets[9].algorithm == "MD5" and assets[9].classification == WEAK_NOW
    assert assets[10].asset_type == "protocol" and assets[10].classification == WEAK_NOW
    assert assets[11].mode == "gcm" and assets[11].classification not in {WEAK_NOW, QUANTUM_VULNERABLE}


def test_python_unrelated_names_are_not_crypto():
    src = "def md5(x):\n    return x\nmd5(1)\nclass RSA:\n    @staticmethod\n    def generate(n): ...\nRSA.generate(512)\n"
    assert detect_python_crypto(src, "x.py") == []


def test_python_syntax_error_returns_nothing():
    assert detect_python_crypto("def (:\n", "bad.py") == []


def test_websocket_handshake_sha1_is_protocol_mandated_not_weak():
    guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    js = f"import {{ createHash }} from 'crypto';\nconst a = createHash('sha1').update(key + '{guid}').digest('base64');\n"
    py = f"import hashlib\naccept = hashlib.sha1((key + '{guid}').encode()).digest()\n"
    for asset in detect_js_crypto(js, "ws.js") + detect_python_crypto(py, "ws.py"):
        assert asset.algorithm == "SHA-1" and asset.classification == "non-security-use"


def test_python_key_type_checks_reveal_loaded_keys():
    src = (
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey\n"
        "from cryptography.hazmat.primitives.asymmetric import mldsa, rsa\n"
        "def load(key, raw):\n"
        "    if not isinstance(key, Ed25519PrivateKey):\n"
        "        raise ValueError\n"
        "    ok = isinstance(key, (rsa.RSAPrivateKey, mldsa.MLDSA65PrivateKey))\n"
        "    pub = Ed25519PublicKey.from_public_bytes(raw)\n"
        "    return isinstance(key, dict), ok, pub\n"
    )
    found = {(a.line, a.algorithm, a.classification) for a in detect_python_crypto(src, "k.py")}
    assert found == {
        (4, "Ed25519", QUANTUM_VULNERABLE),
        (6, "RSA", QUANTUM_VULNERABLE),
        (6, "ML-DSA", PQ_READY),
        (7, "Ed25519", QUANTUM_VULNERABLE),
    }


@pytest.mark.parametrize("hint", ["javascript", "typescript"])
def test_js_node_crypto(hint):
    src = (
        "const crypto = require('node:crypto');\n"
        "import { createHash as ch } from 'crypto';\n"
        "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n"
        "ch('md5').update(x);\n"
        "crypto.createHash('sha256');\n"
        "const c = crypto.createCipheriv('aes-128-ecb', key, null);\n"
        "const d = crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16));\n"
        "crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });\n"
        "crypto.generateKeyPairSync('ml-kem-768');\n"
        "crypto.createECDH('secp384r1');\n"
        "crypto.createCipheriv('des-ede3-cbc', key, iv);\n"
    )
    assets = _by_line(detect_js_crypto(src, "a.js", language=hint))
    assert assets[3].algorithm == "RSA" and assets[3].key_size == 1024 and assets[3].classification == WEAK_NOW
    assert assets[4].algorithm == "MD5" and assets[4].classification == WEAK_NOW
    assert assets[5].algorithm == "SHA-256" and assets[5].classification not in {WEAK_NOW, QUANTUM_VULNERABLE}
    assert assets[6].mode == "ecb" and assets[6].classification == WEAK_NOW
    assert assets[7].static_iv is True and assets[7].classification == WEAK_NOW
    assert assets[8].curve == "P-256" and assets[8].classification == QUANTUM_VULNERABLE
    assert assets[9].algorithm == "ML-KEM" and assets[9].classification == PQ_READY
    assert assets[10].algorithm == "ECDH" and assets[10].classification == QUANTUM_VULNERABLE
    assert assets[11].algorithm == "3DES" and assets[11].classification == WEAK_NOW


def test_js_webcrypto_forge_and_noble():
    src = (
        "import forge from 'node-forge';\n"
        "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\n"
        "import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';\n"
        "await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);\n"
        "await crypto.subtle.digest('SHA-1', data);\n"
        "await window.crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 4096 }, true, ['encrypt']);\n"
        "forge.pki.rsa.generateKeyPair({ bits: 1024 });\n"
        "forge.md.md5.create();\n"
        "const k = ml_kem768.keygen();\n"
        "const h = ml_kem768_x25519.keygen();\n"
    )
    assets = _by_line(detect_js_crypto(src, "w.ts", language="typescript"))
    assert assets[4].algorithm == "ECDSA" and assets[4].curve == "P-256"
    assert assets[5].algorithm == "SHA-1" and assets[5].classification == WEAK_NOW
    assert assets[6].algorithm == "RSA" and assets[6].padding == "oaep" and assets[6].key_size == 4096
    assert assets[7].algorithm == "RSA" and assets[7].key_size == 1024 and assets[7].classification == WEAK_NOW
    assert assets[8].algorithm == "MD5"
    assert assets[9].algorithm == "ML-KEM" and assets[9].classification == PQ_READY
    assert assets[10].classification == HYBRID


def test_js_without_crypto_import_ignores_lookalikes():
    src = "const createHash = (x) => x;\ncreateHash('md5');\nfoo.md.md5.create();\n"
    assert detect_js_crypto(src, "z.js", language="javascript") == []


def test_js_noble_hybrid_module_without_named_curve():
    src = "import { mlkemHybrid } from '@noble/post-quantum/hybrid.js';\nmlkemHybrid.keygen();\n"
    (asset,) = detect_js_crypto(src, "h.js")
    assert asset.algorithm == "ML-KEM+classical" and asset.classification == HYBRID

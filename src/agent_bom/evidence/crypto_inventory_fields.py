"""Tier A evidence keys of quantum-readiness findings.

Algorithm metadata only: the readiness class, the algorithm and its family,
and the parameters that set its strength. Key bytes are never evidence, and
source file paths stay out of Tier A like every other path.
"""

CRYPTO_INVENTORY_FIELDS: frozenset[str] = frozenset(
    {
        "quantum_readiness",
        "algorithm",
        "algorithm_family",
        "variant",
        "primitive",
        "key_size",
        "curve",
        "parameter_set",
        "padding",
    }
)

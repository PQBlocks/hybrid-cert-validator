"""ML-DSA verify utility for official vector testing (S6 support)."""
import oqs

from pqc_wireformat import MLDSAWrapper

# FIPS 204 (final, 2024-08-13) Table 2 — sizes (in bytes) of ML-DSA keys/signatures.
_PARAMETER_SETS = {
    "ML-DSA-44": {"public_key_len": 1312, "signature_len": 2420},
    "ML-DSA-65": {"public_key_len": 1952, "signature_len": 3309},
    "ML-DSA-87": {"public_key_len": 2592, "signature_len": 4627},
}


def verify_mldsa(
    message: bytes,
    signature: bytes,
    public_key: bytes,
    parameter_set: str = "ML-DSA-65",
    context: bytes = b"",
) -> bool:
    """
    Run ML-DSA verification via the maintained library (liboqs via pqc_wireformat).

    This is the delegated ML-DSA verify primitive used by the official-vector
    harness (S6). The product never re-implements FIPS 204.

    - ``parameter_set``: one of ML-DSA-44 / ML-DSA-65 / ML-DSA-87
      (FIPS 204 §6.2). Default is ML-DSA-65, the only profile the product
      enforces at runtime; the harness passes the corpus's own parameter set.
    - ``context``: FIPS 204 §5 context string (empty = pure mode, matching the
      default verify path). Non-empty context calls ``verify_with_ctx_str`` on
      the same maintained primitive.

    Raises:
        TypeError: any argument is not bytes.
        ValueError: parameter_set is not a supported ML-DSA parameter set, or
            public_key / signature length does not match the FIPS 204 Table 2
            size for the set (fail-fast, before any cryptographic operation).
    """
    if not isinstance(message, bytes) or not isinstance(signature, bytes) or not isinstance(public_key, bytes):
        raise TypeError("All arguments must be bytes")
    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    if parameter_set not in _PARAMETER_SETS:
        raise ValueError(f"Unsupported parameter set: {parameter_set!r} (expected one of {sorted(_PARAMETER_SETS)})")

    sizes = _PARAMETER_SETS[parameter_set]
    if len(public_key) != sizes["public_key_len"]:
        raise ValueError(
            f"{parameter_set} public key length: expected {sizes['public_key_len']} bytes, got {len(public_key)}"
        )
    if len(signature) != sizes["signature_len"]:
        raise ValueError(
            f"{parameter_set} signature length: expected {sizes['signature_len']} bytes, got {len(signature)}"
        )

    try:
        if context:
            # pqc_wireformat.MLDSAWrapper.verify has no context argument;
            # the same maintained primitive (oqs.Signature) exposes FIPS 204
            # §5 context-string verification via verify_with_ctx_str.
            sig_obj = oqs.Signature(parameter_set)
            return bool(sig_obj.verify_with_ctx_str(message, signature, context, public_key))
        return bool(MLDSAWrapper.verify(message, signature, public_key, parameter_set))
    except Exception as e:
        # Catching any error from the underlying primitive call for test harness reporting
        print(f"MLDSA verification failed internally: {e}")
        return False

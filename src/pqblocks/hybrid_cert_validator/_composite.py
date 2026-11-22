"""Composite SPKI decode binding (S3 slice).

Wraps `pqc_wireformat.CompositePublicKey.deserialize` with length/tag/trailing-byte
checks and translates `ValueError`/`TypeError` to `InvalidKey` per spec §1.5.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pqc_wireformat import CompositePublicKey as WireCompositeKey

from .errors import InvalidKey

__all__ = [
    "decode_composite_public_key",
    "CompositePublicKey",
]

# ML-DSA-65 public key size per FIPS 204 Table 2
_MLDSA65_PUBLIC_KEY_SIZE = 1952
# Ed25519 public key size (classical half in this composite profile)
_ED25519_PUBLIC_KEY_SIZE = 32


@dataclass(frozen=True)
class CompositePublicKey:
    """Composite public key containing ML-DSA-65 and Ed25519 public keys.

    This is a thin wrapper around `pqc_wireformat.CompositePublicKey` that
    enforces size invariants for the CNSA 2.0 profile.
    """

    mldsa_public_key: bytes
    ed25519_public_key: bytes

    def __post_init__(self) -> None:
        """Validate key sizes after initialization."""
        if len(self.mldsa_public_key) != _MLDSA65_PUBLIC_KEY_SIZE:
            raise InvalidKey(
                f"ML-DSA-65 public key length: expected {_MLDSA65_PUBLIC_KEY_SIZE} bytes, "
                f"got {len(self.mldsa_public_key)}"
            )
        if len(self.ed25519_public_key) != _ED25519_PUBLIC_KEY_SIZE:
            raise InvalidKey(
                f"Ed25519 public key length: expected {_ED25519_PUBLIC_KEY_SIZE} bytes, "
                f"got {len(self.ed25519_public_key)}"
            )

    def serialize(self) -> bytes:
        """Serialize composite public key using length-prefixed format (identical to wireformat)."""
        return WireCompositeKey(
            mldsa_public_key=self.mldsa_public_key,
            ed25519_public_key=self.ed25519_public_key,
        ).serialize()


def decode_composite_public_key(data: bytes) -> CompositePublicKey:
    """Decode composite public key from wire format with strict checks.

    Args:
        data: Wire-format bytes from `pqc_wireformat.CompositePublicKey.serialize()`.

    Returns:
        `CompositePublicKey` wrapper with validated key sizes.

    Raises:
        InvalidKey: If data has trailing bytes, is truncated, has wrong tag/length
            encoding, or decoded keys don't match expected sizes for CNSA 2.0 profile.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidKey("Composite SPKI: expected bytes input")

    # Decode using compliant wireformat
    try:
        wire_key = WireCompositeKey.deserialize(data)
    except ValueError as e:
        # Translate wireformat ValueError to InvalidKey with "Composite SPKI:" prefix
        raise InvalidKey(f"Composite SPKI: {e}") from e
    except TypeError as e:
        raise InvalidKey(f"Composite SPKI: {e}") from e

    # Check for trailing bytes: re-serialize and compare
    # If wire_key.serialize() != data[:len(wire_key.serialize())], there are trailing bytes
    serialized = wire_key.serialize()
    if len(serialized) < len(data):
        trailing = data[len(serialized):]
        raise InvalidKey(
            f"Composite SPKI: trailing bytes after valid composite key ({len(trailing)} bytes)"
        )

    # Wrap in our validated type
    return CompositePublicKey(
        mldsa_public_key=wire_key.mldsa_public_key,
        ed25519_public_key=wire_key.ed25519_public_key,
    )
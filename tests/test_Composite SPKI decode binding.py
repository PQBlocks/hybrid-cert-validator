"""S3 slice tests: Composite SPKI decode binding.

Tests the `_composite.py` wrapper around `pqc_wireformat.CompositePublicKey.deserialize`
with length/tag/trailing-byte checks and `InvalidKey` translation.
Also tests the vendored OIDs module `oids.py`.
"""
import pytest

from pqblocks.hybrid_cert_validator._composite import (
    decode_composite_public_key,
    CompositePublicKey,
)
from pqblocks.hybrid_cert_validator.oids import (
    OID_RSA_SHA256,
    OID_ML_DSA_65,
)
from pqblocks.hybrid_cert_validator.errors import InvalidKey


class TestDecodeCompositePublicKey:
    """Tests for decode_composite_public_key wrapping pqc_wireformat.deserialize."""

    def test_trailing_bytes_raises_invalid_key(self):
        """Trailing bytes after valid composite key must raise InvalidKey."""
        from pqc_wireformat import CompositePublicKey as WireCompositeKey

        mldsa_pk = b"M" * 1952
        ed25519_pk = b"E" * 32
        wire = WireCompositeKey(mldsa_public_key=mldsa_pk, ed25519_public_key=ed25519_pk).serialize()
        # Add trailing garbage byte
        wire_with_trailing = wire + b"\x00"

        with pytest.raises(InvalidKey) as excinfo:
            decode_composite_public_key(wire_with_trailing)

        assert "trailing bytes" in str(excinfo.value).lower()

    def test_truncated_raises_invalid_key(self):
        """Truncated composite key wire format must raise InvalidKey."""
        from pqc_wireformat import CompositePublicKey as WireCompositeKey

        mldsa_pk = b"M" * 1952
        ed25519_pk = b"E" * 32
        wire = WireCompositeKey(mldsa_public_key=mldsa_pk, ed25519_public_key=ed25519_pk).serialize()
        truncated = wire[:-1]  # chop off one byte

        with pytest.raises(InvalidKey) as excinfo:
            decode_composite_public_key(truncated)

        assert "truncated" in str(excinfo.value).lower()

    def test_garbage_raises_invalid_key(self):
        """Completely invalid/garbage input must raise InvalidKey."""
        garbage = b"not a valid composite key wire format at all"

        with pytest.raises(InvalidKey) as excinfo:
            decode_composite_public_key(garbage)

        # Should mention composite SPKI in the error
        assert "composite spki" in str(excinfo.value).lower()

    def test_valid_fixture_round_trip(self):
        """Valid composite public key wire format must decode and round-trip."""
        from pqc_wireformat import CompositePublicKey as WireCompositeKey

        mldsa_pk = b"M" * 1952
        ed25519_pk = b"E" * 32
        wire = WireCompositeKey(mldsa_public_key=mldsa_pk, ed25519_public_key=ed25519_pk).serialize()

        decoded = decode_composite_public_key(wire)

        # Must return our wrapper type
        assert isinstance(decoded, CompositePublicKey)
        # Fields must match
        assert decoded.mldsa_public_key == mldsa_pk
        assert decoded.ed25519_public_key == ed25519_pk
        # serialize() must produce identical wire format
        assert decoded.serialize() == wire


class TestOIDs:
    """Tests for vendored OIDs module."""

    def test_rsa_sha256_oid_correct(self):
        """RSA-SHA256 OID must match standard value."""
        assert OID_RSA_SHA256 == "1.2.840.113549.1.1.11"

    def test_mldsa65_oid_correct(self):
        """ML-DSA-65 OID must match standard value (FIPS 204 / draft composite keys)."""
        assert OID_ML_DSA_65 == "2.16.840.1.101.3.4.3.18"

    def test_oids_are_strings(self):
        """All OIDs must be dotted-decimal strings."""
        assert isinstance(OID_RSA_SHA256, str)
        assert isinstance(OID_ML_DSA_65, str)
        assert all("." in oid for oid in [OID_RSA_SHA256, OID_ML_DSA_65])
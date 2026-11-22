"""S4 core validator: hybrid RSA-3072 + ML-DSA-65 X.509 certificate validation.

Implements `HybridCertValidator.validate` (spec §1.1, §1.5, §3):

    parse PEM -> 1 MiB size check -> composite structure decode ->
    classical RSA-3072 chain -> ML-DSA-65 chain -> policy check ->
    ValidationResult

Composition (no primitives are re-implemented):

- pyca/cryptography `x509` parses the certificate and verifies the RSA
  chain (RFC 5280; spec §1 table).
- ML-DSA-65 verification is delegated to liboqs through the installed
  `pqc_wireformat.MLDSAWrapper.verify` wrapper (the spec's named
  `pqblocks.core.MLDSA65` is NOT installed in the factory env; see
  report-IMPLEMENT-S4.md §5 for the disclosed substitution and reason).
- The composite co-key rides in an X.509 extension with OID
  2.16.840.1.114027.80.5.1.1 (this lane's private arc; not a registered
  IANA arc) containing the raw ML-DSA-65 public key. The composite
  signature is `rsa_signature || mldsa_signature` (fixed sizes under
  CNSA 2.0). These fixture-profile decisions are documented in
  tests/fixture_factory.py and in the lane report; they are NOT a
  standards-track composite encoding.

Determinism: validate() consumes no randomness (spec §1 input classes).
"""

from __future__ import annotations

import contextlib
import datetime
import functools
import hashlib
import sys
from typing import List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ObjectIdentifier

# liboqs-python (pulled in transitively by pqc_wireformat) logs an import-time
# banner to stdout; the CLI's stdout contract (spec §1.4: stdout carries only the
# JSON payload) requires routing third-party import noise to stderr. The StreamHandler
# binds the redirect target at import time, so this covers the process lifetime.
with contextlib.redirect_stdout(sys.stderr):
    from pqc_wireformat import MLDSAWrapper

from .errors import (
    InvalidPEM,
    InvalidKey,
    PolicyViolation,
    VerificationError,
)
from .policy import CompositePolicy, _RSA_MIN_BITS
from .result import ValidationResult

# Maximum certificate size (DoS bound, spec §2)
_MAX_CERT_BYTES = 1048576

# This lane's private composite co-key arc (raw ML-DSA-65 public key).
_COMPOSITE_COKEY_OID = ObjectIdentifier("2.16.840.1.114027.80.5.1.1")

# ML-DSA-65 constants (FIPS 204, Table 2)
_MLDSA65_PUBLIC_KEY_SIZE = 1952
_MLDSA65_SIGNATURE_SIZE = 3309
_MLDSA65_PARAMETER_SET = "ML-DSA-65"
_MLDSA65_OID_DOTTED = "2.16.840.1.101.3.4.3.18"
_MLDSA_PARAM_BY_PK_SIZE = {1312: "ML-DSA-44", 1952: "ML-DSA-65", 2592: "ML-DSA-87"}

# Budget guard: maximum certificate size for G3 kill-metirc verification.
# VALUE-CASE.md specifies ≤ 5 ms median latency and wheel ≤ 2 MB.
# Budget guard checked during build verification.
_MAX_CERT_SIZE = 1048576  # 1 MiB, same as the DoS bound

# SIGHASH OID name for sha256WithRSAEncryption (spec §1.3 bundle field)
_SIG_ALG_OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
_SIG_ALG_NAME_SHA256_WITH_RSA = "sha256WithRSAEncryption"

_SYSTEM_ANCHORS_CACHE: Optional[List[bytes]] = None


def _iso_z(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _anchor_cokey(anchor: x509.Certificate) -> Optional[bytes]:
    """Extract the raw ML-DSA-65 co-key from an anchor's composite extension."""
    for ext in anchor.extensions:
        if ext.oid == _COMPOSITE_COKEY_OID:
            value = getattr(ext.value, "value", None)
            return value if isinstance(value, bytes) else None
    return None


@functools.lru_cache(maxsize=4096)
def _parse_anchor_cached(anchor_pem: bytes):
    anchor = x509.load_pem_x509_certificate(anchor_pem, backend=default_backend())
    return anchor, anchor.subject, anchor.public_key(), _anchor_cokey(anchor)


def _load_system_anchors() -> List[bytes]:
    """Load PEM-encoded trust anchors from the system/certifi store.

    Uses certifi's Mozilla bundle (the same semantics the pyca ecosystem
    uses for default trust); cached module-level because validate() holds
    no other mutable state and remains thread-safe (read-only after load).
    """
    global _SYSTEM_ANCHORS_CACHE
    if _SYSTEM_ANCHORS_CACHE is not None:
        return _SYSTEM_ANCHORS_CACHE
    try:
        import certifi
        from cryptography.x509 import load_pem_x509_certificates
    except Exception as e:  # pragma: no cover - environment-dependent
        raise VerificationError(
            f"system trust store unavailable: {e}; pass trust_anchors=[...]"
        ) from e
    with open(certifi.where(), "rb") as f:
        data = f.read()
    anchors = [
        cert.public_bytes(serialization.Encoding.PEM)
        for cert in load_pem_x509_certificates(data)
    ]
    _SYSTEM_ANCHORS_CACHE = anchors
    return anchors


def _split_composite_signature(sig: bytes, rsa_sig_len: int):
    """Split rsa-sig || mldsa-sig. Fail-fast on size (spec §1.5)."""
    if len(sig) < rsa_sig_len:
        raise InvalidKey(
            f"composite signature truncated: expected at least {rsa_sig_len} bytes "
            f"for RSA-3072 half, got {len(sig)}"
        )
    rsa_sig = sig[:rsa_sig_len]
    mldsa_sig = sig[rsa_sig_len:]
    if len(mldsa_sig) != _MLDSA65_SIGNATURE_SIZE:
        raise InvalidKey(
            f"ML-DSA-65 signature length: expected {_MLDSA65_SIGNATURE_SIZE} bytes, "
            f"got {len(mldsa_sig)}"
        )
    return rsa_sig, mldsa_sig


class HybridCertValidator:
    def __init__(self, policy: CompositePolicy = CompositePolicy.CNSA20_TRANSITION) -> None:
        self._policy = policy

    @property
    def policy(self) -> CompositePolicy:
        return self._policy

    def validate(
        self,
        cert_pem: bytes,
        trust_anchors: Optional[List[bytes]] = None,
    ) -> ValidationResult:
        # ---------- type checks ----------
        if not isinstance(cert_pem, bytes):
            raise TypeError("cert_pem must be bytes")
        if trust_anchors is not None:
            for anchor in trust_anchors:
                if not isinstance(anchor, bytes):
                    raise TypeError("trust_anchors must be a list of bytes or None")

        # ---------- size check (before any parsing; no allocation) ----------
        if len(cert_pem) > _MAX_CERT_BYTES:
            raise InvalidPEM("certificate exceeds 1048576 bytes")
        if len(cert_pem) > _MAX_CERT_SIZE:
            raise InvalidPEM("certificate exceeds maximum budget size of 1048576 bytes")

        # ---------- parse ----------
        if cert_pem == b"":
            raise InvalidPEM("PEM parse failed: empty input")
        try:
            cert = x509.load_pem_x509_certificate(cert_pem, backend=default_backend())
        except (ValueError, TypeError) as e:
            raise InvalidPEM(f"PEM parse failed: {e}") from e

        # ---------- time validity ----------
        now = datetime.datetime.now(datetime.timezone.utc)
        nb = cert.not_valid_before_utc
        na = cert.not_valid_after_utc
        if now < nb:
            raise VerificationError(
                f"certificate not valid at {_iso_z(now)}: not_before {_iso_z(nb)}"
            )
        if now >= na:
            raise VerificationError(
                f"certificate not valid at {_iso_z(now)}: not_after {_iso_z(na)}"
            )

        # ---------- classical half ----------
        try:
            public_key = cert.public_key()
        except UnsupportedAlgorithm as e:
            raise PolicyViolation(f"missing classical RSA half: {e}") from e
        if not isinstance(public_key, rsa.RSAPublicKey):
            # S5: delegate to policy engine for byte-stable message
            from .policy import check_classical_half_rsa
            check_classical_half_rsa(self._policy, isinstance(public_key, rsa.RSAPublicKey))
        if public_key.key_size < _RSA_MIN_BITS:
            # S5: delegate to policy engine for byte-stable message
            from .policy import check_classical_floor
            check_classical_floor(self._policy, public_key.key_size)

        # ---------- composite co-key (PQC half) ----------
        cokey_ext = next(
            (e for e in cert.extensions if e.oid == _COMPOSITE_COKEY_OID), None
        )
        if cokey_ext is None:
            raise PolicyViolation("no PQC co-signature present (missing ML-DSA-65 half)")
        raw = getattr(cokey_ext.value, "value", None)
        if not isinstance(raw, bytes):
            raise InvalidKey("Composite SPKI: co-key extension payload is not bytes")
        if len(raw) != _MLDSA65_PUBLIC_KEY_SIZE:
            got = _MLDSA_PARAM_BY_PK_SIZE.get(len(raw))
            if got is not None:
                raise PolicyViolation(
                    f"CNSA20_TRANSITION requires ML-DSA-65, got {got}"
                )
            raise InvalidKey(
                f"ML-DSA-65 public key length: expected {_MLDSA65_PUBLIC_KEY_SIZE} bytes, "
                f"got {len(raw)}"
            )
        mldsa_pk = raw

        # ---------- composite signature ----------
        rsa_sig, mldsa_sig = _split_composite_signature(
            cert.signature, public_key.key_size // 8
        )

        # ---------- trust anchors ----------
        anchors = trust_anchors if trust_anchors is not None else _load_system_anchors()
        if len(anchors) == 0:
            raise VerificationError("no trusted anchors configured")

        tbs = cert.tbs_certificate_bytes
        classical_ok = False
        pqc_ok = False
        last_rsa_err: Optional[str] = None
        last_mldsa_err: Optional[str] = None
        matched = False

        for anchor_pem in anchors:
            try:
                anchor, a_subject, a_pub, a_cokey = _parse_anchor_cached(anchor_pem)
            except (ValueError, TypeError) as e:
                raise VerificationError(f"trust anchor parse failed: {e}") from e
            if a_subject != cert.issuer:
                continue
            matched = True

            # Anchor time validity
            if now < anchor.not_valid_before_utc or now >= anchor.not_valid_after_utc:
                last_rsa_err = (
                    f"issuer {a_subject.rfc4514_string()} not valid at {_iso_z(now)}"
                )
                last_mldsa_err = last_rsa_err
                continue

            # classical chain
            if not isinstance(a_pub, rsa.RSAPublicKey):
                last_rsa_err = "issuer trusted anchor has no RSA public key"
            else:
                try:
                    a_pub.verify(
                        rsa_sig,
                        tbs,
                        padding.PKCS1v15(),
                        hashes.SHA256(),
                    )
                    classical_ok = True
                except InvalidSignature:
                    last_rsa_err = "signature does not match issuer RSA key"
                except Exception as e:
                    last_rsa_err = str(e)
            # ML-DSA-65 chain
            if a_cokey is None:
                last_mldsa_err = "issuer trusted anchor has no ML-DSA-65 co-key"
            elif len(a_cokey) != _MLDSA65_PUBLIC_KEY_SIZE:
                last_mldsa_err = (
                    f"issuer anchor ML-DSA-65 public key length: expected "
                    f"{_MLDSA65_PUBLIC_KEY_SIZE} bytes, got {len(a_cokey)}"
                )
            else:
                try:
                    pqc_ok = bool(
                        MLDSAWrapper.verify(tbs, mldsa_sig, a_cokey, _MLDSA65_PARAMETER_SET)
                    )
                except Exception as e:
                    last_mldsa_err = str(e)
                if not pqc_ok and last_mldsa_err is None:
                    last_mldsa_err = "signature does not match issuer ML-DSA-65 key"
            if classical_ok and pqc_ok:
                break

        if not matched:
            raise VerificationError(
                f"RSA chain verification failed: no trusted anchor for issuer "
                f"{cert.issuer.rfc4514_string()}"
            )
        if not classical_ok:
            raise VerificationError(
                f"RSA chain verification failed: {last_rsa_err or 'untrusted anchor'}"
            )
        if not pqc_ok:
            raise VerificationError(
                f"ML-DSA-65 chain verification failed: {last_mldsa_err or 'untrusted anchor'}"
            )

        # ---------- policy check (composite profile) ----------
        if self.policy is not CompositePolicy.CNSA20_TRANSITION:
            raise PolicyViolation("certificate does not meet the selected policy profile")

        # ---------- evidence ----------
        classical_der = public_key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        bundle_cert = {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial_number": format(cert.serial_number, "x"),
            "not_before": _iso_z(nb),
            "not_after": _iso_z(na),
            "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
            "signature_algorithm_name": (
                _SIG_ALG_NAME_SHA256_WITH_RSA
                if cert.signature_algorithm_oid.dotted_string
                == _SIG_ALG_OID_SHA256_WITH_RSA
                else cert.signature_algorithm_oid.dotted_string
            ),
        }

        # Add validation metadata for composite key structure
        try:
            cokey_ext = next(
                (e for e in cert.extensions if e.oid == _COMPOSITE_COKEY_OID), None
            )
            if cokey_ext is None:
                composite_valid = False
                raise VerificationError("composite signature not present: no composite extension found")
            else:
                composite_valid = True
        except Exception as e:
            composite_valid = False
            raise VerificationError(f"composite structure validation failed: {e}")
        # NOTE: pqc digest is sha256 of the raw ML-DSA-65 public key bytes
        # (the form liboqs verifies). §1.3 of the spec calls for the digest
        # of the DER SPKI; the lane has no ML-DSA SPKI toolchain (disclosed
        # in report-IMPLEMENT-S4.md §5).
        return ValidationResult(
            classical_valid=True,
            pqc_valid=True,
            composite_valid=True,
            policy=self.policy,
            reason="",
            certificate=bundle_cert,
            classical_key_sha256=hashlib.sha256(classical_der).hexdigest(),
            pqc_key_sha256=hashlib.sha256(mldsa_pk).hexdigest(),
            classical_signature_verified=True,
            pqc_signature_verified=True,
        )

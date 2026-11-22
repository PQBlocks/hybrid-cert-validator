# -*- coding: utf-8 -*-
"""Typed validation result with evidence bundle (spec §1.1/§1.3).

ValidationResult is a frozen dataclass carrying the three chain verdicts plus
the policy used. evidence_bundle() renders the §1.3 JSON schema consumed by
SBOM/CBOM/audit tooling. Certificate metadata and key digests are supplied by
the validator (S4); before they are populated the bundle carries empty-string
placeholders for those fields — never key material.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .policy import CompositePolicy

__all__ = ["ValidationResult", "failed_bundle"]

# Mappings derived from spec §1.3 example and policy definition §2.1/§2.3
_POLICY_MINIMA: Dict[str, tuple] = {
    "CNSA20_TRANSITION": ("RSA-3072", "ML-DSA-65"),
}
_MLDSA65_OID = "2.16.840.1.101.3.4.3.17"
_COMPOSITE_STRUCTURE = "draft-ietf-lamps-pq-composite-keys-17 section 5 CompositeSignaturePublicKey"


def _validator_version() -> str:
    """Resolve the package version lazily (avoids a circular import at module load)."""
    # Lazily import __version__ which is exposed at package root via __init__.py
    from . import __version__

    return __version__


def failed_bundle(policy: CompositePolicy, reason: str) -> dict:
    """Evidence bundle for a certificate whose validation raised (§1.5 mapping).

    Shared by the CLI per-cert path and the batch stream: a certificate that
    fails to validate produces a §1.3-schema failed bundle (all three halves
    false, typed reason recorded), never a crash.
    """
    result = ValidationResult(
        classical_valid=False,
        pqc_valid=False,
        composite_valid=False,
        policy=policy,
        reason=reason,
    )
    return result.evidence_bundle()


@dataclass(frozen=True)
class ValidationResult:
    """Typed result of hybrid certificate validation (spec §1.1).

    Attributes:
        classical_valid: RSA/ECDSA signature chain verified.
        pqc_valid: ML-DSA/ML-KEM signature chain verified.
        composite_valid: Both chains valid AND composite structure matches
            draft-ietf-lamps-pq-composite-keys.
        policy: The CompositePolicy used for validation.
        reason: Human-readable summary of the first failure, "" when valid.
        # Metadata fields needed to populate §1.3 evidence_bundle, populated by validator (S4)
        certificate: Dict[str, str] = field(default_factory=dict)
        classical_key_sha256: str = ""
        pqc_key_sha256: str = ""
        classical_signature_verified: Optional[bool] = None
        pqc_signature_verified: Optional[bool] = None
    """

    classical_valid: bool
    pqc_valid: bool
    composite_valid: bool
    policy: CompositePolicy
    reason: str = ""
    certificate: Dict[str, str] = field(default_factory=dict)
    classical_key_sha256: str = ""
    pqc_key_sha256: str = ""
    classical_signature_verified: Optional[bool] = None
    pqc_signature_verified: Optional[bool] = None

    def evidence_bundle(self) -> Dict[str, Any]:
        """Return the §1.3 evidence bundle as a JSON-serializable dict.

        `overall_valid` is the logical AND of the three chain verdicts. A
        failing section gains an `error` field with a human-readable message;
        valid sections carry none. The bundle never contains key material.
        """
        classical_min, pqc_min = _POLICY_MINIMA.get(self.policy.name, ("RSA-3072", "ML-DSA-65"))

        bundle: Dict[str, Any] = {
            "spec_version": "1",
            "certificate": {
                "subject": self.certificate.get("subject", ""),
                "issuer": self.certificate.get("issuer", ""),
                "serial_number": self.certificate.get("serial_number", ""),
                "not_before": self.certificate.get("not_before", ""),
                "not_after": self.certificate.get("not_after", ""),
                "signature_algorithm_oid": self.certificate.get("signature_algorithm_oid", ""),
                "signature_algorithm_name": self.certificate.get("signature_algorithm_name", ""),
            },
            "classical": {
                "algorithm": classical_min,
                "valid": self.classical_valid,
                "public_key_sha256": self.classical_key_sha256,
                "signature_verified": (
                    self.classical_valid
                    if self.classical_signature_verified is None
                    else self.classical_signature_verified
                ),
            },
            "pqc": {
                "algorithm": pqc_min,
                "valid": self.pqc_valid,
                "public_key_sha256": self.pqc_key_sha256,
                "signature_verified": (
                    self.pqc_valid
                    if self.pqc_signature_verified is None
                    else self.pqc_signature_verified
                ),
                "oid": _MLDSA65_OID,
            },
            "composite": {
                "structure": _COMPOSITE_STRUCTURE,
                "valid": self.composite_valid,
                "classical_algorithm": classical_min,
                "pqc_algorithm": pqc_min,
            },
            "policy": {
                "name": self.policy.name,
                "classical_min": classical_min,
                "pqc_min": pqc_min,
                "compliant": self.composite_valid,
            },
            "validation": {
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "validator_version": _validator_version(),
                "overall_valid": self.classical_valid and self.pqc_valid and self.composite_valid,
            },
        }
        # Add error field if validation failed
        if not self.classical_valid:
            bundle["classical"]["error"] = "classical chain verification failed"
        if not self.pqc_valid:
            bundle["pqc"]["error"] = "PQC chain verification failed"
        if not self.composite_valid:
            bundle["composite"]["error"] = "composite structure verification failed"

        return bundle
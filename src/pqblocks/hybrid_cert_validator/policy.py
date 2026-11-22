"""Regulatory policy profiles for hybrid certificate validation.

Spec §2 (Parameter Policy) + §3 (Ledger) S5 contract:
- CompositePolicy enum with CNSA20_TRANSITION profile
- Per-profile floors: RSA-3072 minimum, ML-DSA-65 minimum
- PolicyViolation raised with §1.5 message templates
- check_* functions used by validator for centralized policy enforcement
"""

from __future__ import annotations

from enum import Enum

from .errors import PolicyViolation


class CompositePolicy(Enum):
    """Regulatory policy profiles for hybrid certificate validation."""

    CNSA20_TRANSITION = "cnsa20_transition"  # classical RSA-3072 + ML-DSA-65 minimum

    # Per-profile floor parameters (spec §2). Modelled as enum properties
    # per spec's "per-profile floor parameters" wording. A YAML/JSON
    # parameter table is a G2-decision extension for v2.

    @property
    def classical_min_bits(self) -> int:
        """Minimum classical key size in bits."""
        return 3072

    @property
    def classical_algorithm(self) -> str:
        """Classical algorithm name."""
        return "RSA-3072"

    @property
    def pqc_algorithm(self) -> str:
        """PQC algorithm name."""
        return "ML-DSA-65"

    @property
    def pqc_public_key_size(self) -> int:
        """PQC public key size in bytes."""
        return 1952

    @property
    def pqc_signature_size(self) -> int:
        """PQC signature size in bytes."""
        return 3309


# Backward-compat alias (validator.py currently imports this)
_RSA_MIN_BITS = CompositePolicy.CNSA20_TRANSITION.classical_min_bits

# §1.5 message templates (kept byte-stable for downstream assertions).
RSA_FLOOR_TEMPLATE = "CNSA20_TRANSITION requires RSA-3072, got RSA-{actual}"
ML_DSA_FLOOR_TEMPLATE = "CNSA20_TRANSITION requires ML-DSA-65, got {actual}"
MISSING_PQC_HALF_TEMPLATE = "no PQC co-signature present (missing ML-DSA-65 half)"
MISSING_CLASSICAL_HALF_TEMPLATE = (
    "CNSA20_TRANSITION requires RSA-3072 classical half, got non-RSA key"
)
UNKNOWN_POLICY_TEMPLATE = "certificate does not meet the selected policy profile"


def check_policy(policy) -> None:
    """Validate that the policy is a supported profile.

    Raises:
        PolicyViolation: with §1.5 message if the policy is not supported.
    """
    if not isinstance(policy, CompositePolicy):
        raise PolicyViolation(UNKNOWN_POLICY_TEMPLATE)


def check_classical_floor(
    policy: CompositePolicy,
    key_size: int,
) -> None:
    """Validate classical key meets the profile floor.

    Raises:
        PolicyViolation: with §1.5 message if key_size < profile floor.
    """
    if key_size < policy.classical_min_bits:
        raise PolicyViolation(
            RSA_FLOOR_TEMPLATE.format(actual=key_size)
        )


def check_pqc_floor(
    policy: CompositePolicy,
    algorithm: str,
) -> None:
    """Validate PQC algorithm meets the profile floor.

    Raises:
        PolicyViolation: with §1.5 message if algorithm != profile floor.
    """
    if algorithm != policy.pqc_algorithm:
        raise PolicyViolation(
            ML_DSA_FLOOR_TEMPLATE.format(actual=algorithm)
        )


def check_classical_half_rsa(
    policy: CompositePolicy,
    is_rsa: bool,
) -> None:
    """Validate the classical half is RSA.

    Raises:
        PolicyViolation: with §1.5 message if not RSA.
    """
    if not is_rsa:
        raise PolicyViolation(MISSING_CLASSICAL_HALF_TEMPLATE)


def check_pqc_half_present(
    policy: CompositePolicy,
    present: bool,
) -> None:
    """Validate the PQC half is present.

    Raises:
        PolicyViolation: with §1.5 message if PQC half is missing.
    """
    if not present:
        raise PolicyViolation(MISSING_PQC_HALF_TEMPLATE)


__all__ = [
    "CompositePolicy",
    "_RSA_MIN_BITS",
    "RSA_FLOOR_TEMPLATE",
    "ML_DSA_FLOOR_TEMPLATE",
    "MISSING_PQC_HALF_TEMPLATE",
    "MISSING_CLASSICAL_HALF_TEMPLATE",
    "UNKNOWN_POLICY_TEMPLATE",
    "check_policy",
    "check_classical_floor",
    "check_pqc_floor",
    "check_classical_half_rsa",
    "check_pqc_half_present",
]
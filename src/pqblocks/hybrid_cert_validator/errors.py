"""Typed exception hierarchy for hybrid certificate validation (spec §1.1/§2.5).

Every public API failure raises one of these exceptions; no bare Exception or
AssertionError escapes (spec §2.5).
"""
from __future__ import annotations

__all__ = [
    "ValidationError",
    "InvalidPEM",
    "InvalidKey",
    "PolicyViolation",
    "VerificationError",
]


class ValidationError(Exception):
    """Base exception for validation failures (spec §1.1)."""


class InvalidPEM(ValidationError):
    """Certificate PEM parsing failed (empty input, malformed base64, not X.509)."""


class InvalidKey(ValidationError):
    """Public/private key format or size invalid for the declared algorithm."""


class PolicyViolation(ValidationError):
    """Certificate does not meet the selected policy profile (e.g. CNSA 2.0)."""


class VerificationError(ValidationError):
    """Signature verification failed on the classical or PQC chain."""
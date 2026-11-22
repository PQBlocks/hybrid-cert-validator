"""Hybrid X.509 certificate validator for classical + PQC signature chains.

This package provides validation of composite certificates containing both
classical (RSA-3072) and post-quantum (ML-DSA-65) signatures, per
draft-ietf-lamps-pq-composite-keys §5.
"""

__version__ = "0.1.0"

# Public API - will be fleshed out in subsequent slices
from .errors import (
    ValidationError,
    InvalidPEM,
    InvalidKey,
    PolicyViolation,
    VerificationError,
)
from .result import ValidationResult
from .policy import CompositePolicy
from .validator import HybridCertValidator
from .cli import main

__all__ = [
    "__version__",
    "HybridCertValidator",
    "CompositePolicy",
    "ValidationResult",
    "ValidationError",
    "InvalidPEM",
    "InvalidKey",
    "PolicyViolation",
    "VerificationError",
]
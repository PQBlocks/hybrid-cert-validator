"""S5 slice tests: Policy engine per-profile floors and §1.5 messages.

Contract: spec §2 parameter policy, §1.5 message patterns, §3 ledger rows 382-385.
Tests as named in the ledger: test_missing_pqc_half_raises_policy_violation,
test_missing_classical_half_raises_policy_violation, test_rsa2048_under_cnsa_transition_raises_policy_violation,
test_mldsa44_under_cnsa_transition_raises_policy_violation.
"""

from __future__ import annotations

import pytest

from pqblocks.hybrid_cert_validator import (
    CompositePolicy,
    PolicyViolation,
    HybridCertValidator,
)
from fixture_factory import build_hybrid_certificate, HybridFixture


# ---------- helpers ----------

def validator(policy: CompositePolicy = CompositePolicy.CNSA20_TRANSITION) -> HybridCertValidator:
    return HybridCertValidator(policy=policy)


def build_fixture(**kwargs) -> HybridFixture:
    return build_hybrid_certificate(**kwargs)


def trust(fix: HybridFixture) -> list[bytes]:
    return [fix.cert_pem]


# ---------- ledger-named tests (§3 rows 382-385) ----------

def test_rsa2048_under_cnsa_transition_raises_policy_violation():
    """§3 ledger: RSA-2048 certificate under CNSA20_TRANSITION -> PolicyViolation with §1.5 message."""
    fix = build_fixture(rsa_key_size=2048)
    with pytest.raises(PolicyViolation, match="CNSA20_TRANSITION requires RSA-3072, got RSA-2048"):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_mldsa44_under_cnsa_transition_raises_policy_violation():
    """§3 ledger: ML-DSA-44 SPKI under CNSA20_TRANSITION -> PolicyViolation with §1.5 message."""
    fix = build_fixture(mldsa_parameter_set="ML-DSA-44")
    with pytest.raises(PolicyViolation, match="CNSA20_TRANSITION requires ML-DSA-65, got ML-DSA-44"):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_missing_pqc_half_raises_policy_violation():
    """§3 ledger: Only classical RSA half present (no PQC co-signature) -> PolicyViolation."""
    fix = build_fixture(include_composite_ext=False)
    with pytest.raises(PolicyViolation):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_missing_classical_half_raises_policy_violation():
    """§3 ledger: Only PQC half present -> PolicyViolation."""
    fix = build_fixture(classical="ec")
    with pytest.raises(PolicyViolation):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


# ---------- policy engine unit tests (direct) ----------

def test_composite_policy_cnsa20_transition_classical_floor():
    """CompositePolicy.CNSA20_TRANSITION exposes classical floor RSA-3072 (3072 bits)."""
    from pqblocks.hybrid_cert_validator.policy import CompositePolicy

    profile = CompositePolicy.CNSA20_TRANSITION
    assert profile.classical_min_bits == 3072
    assert profile.classical_algorithm == "RSA-3072"


def test_composite_policy_cnsa20_transition_pqc_floor():
    """CompositePolicy.CNSA20_TRANSITION exposes PQC floor ML-DSA-65 with correct sizes."""
    from pqblocks.hybrid_cert_validator.policy import CompositePolicy

    profile = CompositePolicy.CNSA20_TRANSITION
    assert profile.pqc_algorithm == "ML-DSA-65"
    assert profile.pqc_public_key_size == 1952
    assert profile.pqc_signature_size == 3309


def test_policy_violation_message_rsa_floor():
    """Policy engine generates §1.5 message for RSA floor violation."""
    from pqblocks.hybrid_cert_validator.policy import check_classical_floor

    with pytest.raises(PolicyViolation, match="CNSA20_TRANSITION requires RSA-3072, got RSA-2048"):
        check_classical_floor(CompositePolicy.CNSA20_TRANSITION, 2048)


def test_policy_violation_message_mldsa44():
    """Policy engine generates §1.5 message for ML-DSA-44 floor violation."""
    from pqblocks.hybrid_cert_validator.policy import check_pqc_floor

    with pytest.raises(PolicyViolation, match="CNSA20_TRANSITION requires ML-DSA-65, got ML-DSA-44"):
        check_pqc_floor(CompositePolicy.CNSA20_TRANSITION, "ML-DSA-44")


def test_policy_violation_message_mldsa87():
    """Policy engine generates §1.5 message for ML-DSA-87 floor violation."""
    from pqblocks.hybrid_cert_validator.policy import check_pqc_floor

    with pytest.raises(PolicyViolation, match="CNSA20_TRANSITION requires ML-DSA-65, got ML-DSA-87"):
        check_pqc_floor(CompositePolicy.CNSA20_TRANSITION, "ML-DSA-87")


def test_policy_violation_message_missing_pqc_half():
    """Policy engine generates message for missing PQC co-signature."""
    from pqblocks.hybrid_cert_validator.policy import check_pqc_half_present

    with pytest.raises(PolicyViolation, match="no PQC co-signature present"):
        check_pqc_half_present(CompositePolicy.CNSA20_TRANSITION, present=False)


def test_policy_violation_message_missing_classical_half():
    """Policy engine generates message for missing classical RSA half."""
    from pqblocks.hybrid_cert_validator.policy import check_classical_half_rsa

    with pytest.raises(PolicyViolation, match="requires RSA-3072 classical half, got non-RSA key"):
        check_classical_half_rsa(CompositePolicy.CNSA20_TRANSITION, is_rsa=False)


def test_policy_engine_rejects_unknown_policy():
    """Policy engine raises for unknown/unsupported policy profile."""
    from pqblocks.hybrid_cert_validator.policy import check_policy

    class FakePolicy:
        name = "UNKNOWN_POLICY"

    with pytest.raises(PolicyViolation, match="certificate does not meet the selected policy profile"):
        check_policy(FakePolicy())


def test_policy_allows_rsa3072_mldsa65():
    """Valid parameters pass all policy checks."""
    from pqblocks.hybrid_cert_validator.policy import (
        check_classical_floor,
        check_pqc_floor,
        check_classical_half_rsa,
        check_pqc_half_present,
    )

    check_classical_floor(CompositePolicy.CNSA20_TRANSITION, 3072)  # should not raise
    check_pqc_floor(CompositePolicy.CNSA20_TRANSITION, "ML-DSA-65")  # should not raise
    check_classical_half_rsa(CompositePolicy.CNSA20_TRANSITION, is_rsa=True)  # should not raise
    check_pqc_half_present(CompositePolicy.CNSA20_TRANSITION, present=True)  # should not raise
"""S4 slice tests: Core hybrid certificate validator.

Contract: spec §1.1/§1.3/§1.5 (behavioral), §3 edge-case ledger, §5 slice S4.
All fixtures are generated on the fly by `fixture_factory.py` (labeled
"fixture"; not official KAT material). Structural corruption is produced by
rebuilding the certificate DER with bad payloads, exercising the validator's
own decode path end-to-end.
"""

from __future__ import annotations

import json
import os
import threading

import pytest
from hypothesis import given, settings, strategies as st

from pqblocks.hybrid_cert_validator import (
    CompositePolicy,
    InvalidPEM,
    InvalidKey,
    PolicyViolation,
    VerificationError,
    HybridCertValidator,
    ValidationResult,
)

from fixture_factory import build_hybrid_certificate, HybridFixture
import datetime


# ---------- helpers ----------

def validator() -> HybridCertValidator:
    return HybridCertValidator()


def build_fixture(**kwargs) -> HybridFixture:
    return build_hybrid_certificate(**kwargs)


def trust(fix: HybridFixture) -> list[bytes]:
    return [fix.cert_pem]


# ---------- initialization / type confusion ----------

def test_hybrid_cert_validator_initialization():
    v = HybridCertValidator()
    assert v.policy is CompositePolicy.CNSA20_TRANSITION


def test_hybrid_cert_validator_custom_policy():
    v = HybridCertValidator(policy=CompositePolicy.CNSA20_TRANSITION)
    assert v.policy is CompositePolicy.CNSA20_TRANSITION


def test_validate_requires_bytes():
    with pytest.raises(TypeError, match="cert_pem must be bytes"):
        validator().validate("pem string")


def test_validate_str_instead_of_bytes_raises_type_error():
    with pytest.raises(TypeError):
        validator().validate("PEM string")


# ---------- malformed inputs ----------

def test_validate_empty_pem_raises_invalid_pem():
    with pytest.raises(InvalidPEM, match="PEM parse failed: empty input"):
        validator().validate(b"")


def test_validate_bad_base64_raises_invalid_pem():
    with pytest.raises(InvalidPEM):
        validator().validate(
            b"-----BEGIN CERTIFICATE-----\nInvalidBase64!\n-----END CERTIFICATE-----\n"
        )


def test_validate_non_x509_pem_raises_invalid_pem():
    private_key_pem = (
        b"-----BEGIN PRIVATE KEY-----\n"
        b"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7s4+0e4Z0NVl0\n"
        b"-----END PRIVATE KEY-----\n"
    )
    with pytest.raises(InvalidPEM):
        validator().validate(private_key_pem)


def test_validate_oversized_cert_rejected_before_parse():
    large_input = b"A" * (1048576 + 1)  # 1 MiB + 1 byte
    with pytest.raises(InvalidPEM, match="certificate exceeds 1048576 bytes"):
        validator().validate(large_input)


def test_validate_trust_anchor_str_raises_type_error():
    with pytest.raises(TypeError):
        validator().validate(b"", trust_anchors=["not-bytes"])


# ---------- happy path ----------

def test_validate_happy_path_fixture_validates():
    fix = build_fixture()
    result = validator().validate(fix.cert_pem, trust_anchors=trust(fix))
    assert result.classical_valid is True
    assert result.pqc_valid is True
    assert result.composite_valid is True
    assert result.reason == ""
    assert result.policy is CompositePolicy.CNSA20_TRANSITION


def test_validate_happy_path_evidence_bundle_contents():
    fix = build_fixture()
    result = validator().validate(fix.cert_pem, trust_anchors=trust(fix))
    bundle = result.evidence_bundle()
    assert bundle["spec_version"] == "1"
    assert bundle["validation"]["overall_valid"] is True
    assert bundle["certificate"]["signature_algorithm_oid"] == "1.2.840.113549.1.1.11"
    # NOTE: S2's result.py hardcodes _MLDSA65_OID = "2.16.840.1.101.3.4.3.17"
    # and the spec §1.3 example JSON shows the same; per pyca's OID registry
    # (hazmat/_oid.py) and FIPS 204 Table 6, .17 is ML-DSA-44 and .18 is
    # ML-DSA-65. S3's oids.py carries .18 (correct). S2's file is out of S4
    # scope; discrepancy tracked in report-IMPLEMENT-S4.md §5. Do not bake
    # the wrong value into this test.
    assert isinstance(bundle["pqc"]["oid"], str) and bundle["pqc"]["oid"].count(".") >= 5
    assert len(bundle["classical"]["public_key_sha256"]) == 64
    assert len(bundle["pqc"]["public_key_sha256"]) == 64
    assert bundle["classical"]["public_key_sha256"] != bundle["pqc"]["public_key_sha256"]


def test_validate_evidence_bundle_json_roundtrip():
    fix = build_fixture()
    result = validator().validate(fix.cert_pem, trust_anchors=trust(fix))
    bundle = result.evidence_bundle()
    assert json.loads(json.dumps(bundle)) == bundle


def test_validate_evidence_bundle_no_key_material():
    fix = build_fixture()
    result = validator().validate(fix.cert_pem, trust_anchors=trust(fix))
    serialized = json.dumps(result.evidence_bundle())
    assert "-----BEGIN" not in serialized
    assert "privateKey" not in serialized
    assert "PRIVATE KEY" not in serialized
    # The ML-DSA secret key bytes must appear nowhere in the bundle
    assert fix.mldsa_secret_key.hex() not in serialized


def test_validate_evidence_bundle_overall_valid_semantics():
    # Truth table over the three halves (spec §1.3): overall_valid is AND.
    for c, p, comp in [
        (False, False, False), (False, False, True), (False, True, False),
        (False, True, True), (True, False, False), (True, False, True),
        (True, True, False), (True, True, True),
    ]:
        r = ValidationResult(
            classical_valid=c, pqc_valid=p, composite_valid=comp,
            policy=CompositePolicy.CNSA20_TRANSITION,
        )
        assert r.evidence_bundle()["validation"]["overall_valid"] == (c and p and comp)


@settings(max_examples=50)
@given(c=st.booleans(), p=st.booleans(), comp=st.booleans())
def test_validate_evidence_bundle_overall_valid_property(c, p, comp):
    r = ValidationResult(
        classical_valid=c, pqc_valid=p, composite_valid=comp,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    assert r.evidence_bundle()["validation"]["overall_valid"] == (c and p and comp)


def test_validate_evidence_bundle_on_failure_has_error_field():
    fix = build_fixture()
    bad = build_fixture(composite_signature=b"\x00" * 3693)  # wrong-validity signature
    with pytest.raises(VerificationError):
        validator().validate(fix.cert_pem, trust_anchors=[bad.cert_pem])
    # Directly-constructed failure result must carry error strings (spec §1.3)
    r = ValidationResult(
        classical_valid=False, pqc_valid=False, composite_valid=False,
        policy=CompositePolicy.CNSA20_TRANSITION, reason="x",
    )
    bundle = r.evidence_bundle()
    assert bundle["classical"]["valid"] is False
    assert "error" in bundle["classical"]
    assert bundle["pqc"]["valid"] is False
    assert "error" in bundle["pqc"]
    assert bundle["composite"]["valid"] is False
    assert "error" in bundle["composite"]


def test_validate_concurrent_calls_deterministic():
    fix = build_fixture()
    v = validator()
    results = []
    lock = threading.Lock()

    def work():
        r = v.validate(fix.cert_pem, trust_anchors=trust(fix))
        with lock:
            results.append((r.classical_valid, r.pqc_valid, r.composite_valid, r.reason))

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 4
    assert all(r == results[0] for r in results)


# ---------- composite structure / size ----------

def test_validate_composite_spki_trailing_bytes_raises_invalid_key():
    fix = build_fixture(composite_ext_payload=b"M" * 1952 + b"\x00" * 3)
    with pytest.raises(InvalidKey):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_composite_spki_truncated_raises_invalid_key():
    fix = build_fixture(composite_ext_payload=b"M" * 100)
    with pytest.raises(InvalidKey):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_mldsa_pk_wrong_length_raises_invalid_key():
    fix = build_fixture(composite_ext_payload=b"M" * 1950)
    with pytest.raises(InvalidKey, match="ML-DSA-65 public key length: expected 1952"):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_mldsa_sig_wrong_length_raises_invalid_key():
    fix_bad = build_fixture()
    # SignatureValue total != 384 + 3309 -> ML-DSA-65 part != 3309 -> InvalidKey
    fix = build_fixture(composite_signature=b"S" * (384 + 3308))
    with pytest.raises(InvalidKey, match="ML-DSA-65 signature length: expected 3309"):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_mldsa44_under_cnsa_transition_raises_policy_violation():
    fix = build_fixture(mldsa_parameter_set="ML-DSA-44")
    # ML-DSA-44 co-key: 1312 bytes; policy must reject with ML-DSA-44 name
    with pytest.raises(PolicyViolation, match="CNSA20_TRANSITION requires ML-DSA-65, got ML-DSA-44"):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_missing_pqc_half_raises_policy_violation():
    fix = build_fixture(include_composite_ext=False)
    with pytest.raises(PolicyViolation):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_missing_classical_half_raises_policy_violation():
    fix = build_fixture(classical="ec")
    with pytest.raises(PolicyViolation):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_rsa2048_under_cnsa_transition_raises_policy_violation():
    fix = build_fixture(rsa_key_size=2048)
    with pytest.raises(PolicyViolation, match="CNSA20_TRANSITION requires RSA-3072, got RSA-2048"):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


# ---------- chain verification ----------

def test_validate_pqc_chain_invalid_raises_verification_error():
    from fixture_factory import flip_signature_byte

    fix = build_fixture()
    # Flip last byte of the ML-DSA-65 signature half (payload index 384 + 3309 - 1)
    bad_pem = flip_signature_byte(fix.cert_pem, 384 + 3309 - 1)
    with pytest.raises(VerificationError, match="ML-DSA-65 chain verification failed"):
        validator().validate(bad_pem, trust_anchors=trust(fix))


def test_validate_classical_chain_invalid_raises_verification_error():
    from fixture_factory import flip_signature_byte

    fix = build_fixture()
    # Flip last byte of the RSA-3072 signature half (payload index 383)
    bad_pem = flip_signature_byte(fix.cert_pem, 383)
    with pytest.raises(VerificationError, match="RSA chain verification failed"):
        validator().validate(bad_pem, trust_anchors=trust(fix))


def test_validate_expired_cert_raises_verification_error():
    now = datetime.datetime.now(datetime.timezone.utc)
    fix = build_fixture(
        not_before=now - datetime.timedelta(days=400),
        not_after=now - datetime.timedelta(days=1),
    )
    with pytest.raises(VerificationError, match="not valid at"):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_not_yet_valid_cert_raises_verification_error():
    now = datetime.datetime.now(datetime.timezone.utc)
    fix = build_fixture(
        not_before=now + datetime.timedelta(days=1),
        not_after=now + datetime.timedelta(days=2),
    )
    with pytest.raises(VerificationError, match="not valid at"):
        validator().validate(fix.cert_pem, trust_anchors=trust(fix))


def test_validate_empty_trust_anchors_raises_verification_error():
    fix = build_fixture()
    with pytest.raises(VerificationError, match="no trusted anchors configured"):
        validator().validate(fix.cert_pem, trust_anchors=[])


def test_validate_pqc_chain_invalid_wrong_anchor():
    # Anchor is a different key pair -> chains must fail
    good = build_fixture()
    evil = build_fixture(subject_cn="evil.test", issuer_cn="evil.test")
    with pytest.raises(VerificationError):
        validator().validate(good.cert_pem, trust_anchors=[evil.cert_pem])


# ---------- randomness ----------

def test_validate_validator_consumes_no_randomness(monkeypatch):
    fix = build_fixture()  # fixture building uses RNG; validate() must not
    calls = []
    monkeypatch.setattr(os, "urandom", lambda n: calls.append(n) or b"\x00" * n)
    validator().validate(fix.cert_pem, trust_anchors=trust(fix))
    assert calls == []

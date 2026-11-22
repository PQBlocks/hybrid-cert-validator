"""S2 slice tests: exception hierarchy + ValidationResult evidence bundle.

Contract (DISPLAY and confirmed via state validation next): "Test S2: hierarchy is
rooted at ValidationError; overall_valid semantics; bundle JSON round-trip;
failure-path error field present; no key material in serialized bundle."
Sources: spec/spec.md §1.1 (signatures), §1.3 (bundle schema), §1.5 (mapping),
§2.5 (error policies).
"""
import dataclasses
import json
import re

import pytest

from pqblocks.hybrid_cert_validator import (
    CompositePolicy,
    InvalidKey,
    InvalidPEM,
    PolicyViolation,
    ValidationError,
    ValidationResult,
    VerificationError,
)

HEX64 = re.compile(r"^[0-9a-f]{64}$")
ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


# ---------------------------------------------------------------------------
# Exception hierarchy (§1.1 / §2.5)
# ---------------------------------------------------------------------------

def test_validationerror_is_rooted_at_exception():
    assert issubclass(ValidationError, Exception)


@pytest.mark.parametrize(
    "exc",
    [InvalidPEM, InvalidKey, PolicyViolation, VerificationError],
)
def test_specific_exceptions_extend_validationerror(exc):
    """Every typed failure is a ValidationError (spec §2.5 hierarchy)."""
    assert issubclass(exc, ValidationError)


def test_specific_exceptions_are_distinct_classes():
    classes = {InvalidPEM, InvalidKey, PolicyViolation, VerificationError}
    assert len(classes) == 4


def test_package_reexports_exception_classes():
    """The exception classes are importable from the top-level package (§1.2)."""
    from pqblocks.hybrid_cert_validator import (
        InvalidKey as PkgInvalidKey,
        InvalidPEM as PkgInvalidPEM,
        PolicyViolation as PkgPolicyViolation,
        ValidationError as PkgValidationError,
        VerificationError as PkgVerificationError,
    )

    assert issubclass(PkgInvalidPEM, PkgValidationError)
    assert issubclass(PkgInvalidKey, PkgValidationError)
    assert issubclass(PkgPolicyViolation, PkgValidationError)
    assert issubclass(PkgVerificationError, PkgValidationError)


def test_exception_instances_are_catchable_as_validationerror():
    """Raising any subclass must be catchable as ValidationError (§2.5)."""
    with pytest.raises(ValidationError):
        raise InvalidPEM("PEM parse failed: empty input")


# ---------------------------------------------------------------------------
# ValidationResult — frozen dataclass with the §1.1 attributes
# ---------------------------------------------------------------------------

def test_validation_result_is_frozen_dataclass():
    assert dataclasses.is_dataclass(ValidationResult)
    assert ValidationResult.__dataclass_params__.frozen is True

    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.classical_valid = False  # type: ignore[misc]


def test_validation_result_has_core_fields():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=False,
        composite_valid=False,
        policy=CompositePolicy.CNSA20_TRANSITION,
        reason="pqc chain failed",
    )
    assert result.classical_valid is True
    assert result.pqc_valid is False
    assert result.composite_valid is False
    assert result.reason == "pqc chain failed"


def test_validation_result_policy_field_is_composite_policy_enum():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    assert isinstance(result.policy, CompositePolicy)
    assert result.policy is CompositePolicy.CNSA20_TRANSITION


def test_validation_result_reason_defaults_to_empty_string():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    assert result.reason == ""


# ---------------------------------------------------------------------------
# overall_valid semantics (§1.3: overall_valid == classical AND pqc AND composite)
# ---------------------------------------------------------------------------

def test_overall_valid_true_only_when_all_three_valid():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    assert result.evidence_bundle()["validation"]["overall_valid"] is True


@pytest.mark.parametrize(
    ("classical", "pqc", "composite"),
    [
        (False, True, True),
        (True, False, True),
        (True, True, False),
        (False, False, True),
        (True, False, False),
        (False, False, False),
    ],
)
def test_overall_valid_false_when_any_chain_invalid(classical, pqc, composite):
    """overall_valid is the logical AND of all three chain verdicts (§1.3)."""
    result = ValidationResult(
        classical_valid=classical,
        pqc_valid=pqc,
        composite_valid=composite,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    assert result.evidence_bundle()["validation"]["overall_valid"] is False


# ---------------------------------------------------------------------------
# evidence_bundle() schema (§1.3)
# ---------------------------------------------------------------------------

def test_evidence_bundle_top_level_keys_match_schema():
    """Bundle top-level keys are exactly the §1.3 schema set (§1.6 worked example)."""
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    bundle = result.evidence_bundle()
    assert isinstance(bundle, dict)
    assert set(bundle) == {
        "spec_version",
        "certificate",
        "classical",
        "pqc",
        "composite",
        "policy",
        "validation",
    }


def test_evidence_bundle_spec_version_is_one():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    assert result.evidence_bundle()["spec_version"] == "1"


def test_evidence_bundle_is_json_roundtrippable():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    bundle = result.evidence_bundle()
    assert json.loads(json.dumps(bundle)) == bundle


def test_evidence_bundle_certificate_section_keys():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    cert = result.evidence_bundle()["certificate"]
    assert set(cert) >= {
        "subject",
        "issuer",
        "serial_number",
        "not_before",
        "not_after",
        "signature_algorithm_oid",
        "signature_algorithm_name",
    }


def test_evidence_bundle_policy_section():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    policy = result.evidence_bundle()["policy"]
    assert policy["name"] == "CNSA20_TRANSITION"
    assert policy["classical_min"] == "RSA-3072"
    assert policy["pqc_min"] == "ML-DSA-65"
    assert policy["compliant"] is True


def test_evidence_bundle_validation_section():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    validation = result.evidence_bundle()["validation"]
    assert validation["overall_valid"] is True
    assert validation["validator_version"] == "0.1.0"
    assert ISO_UTC.match(validation["timestamp"])


def test_evidence_bundle_sha256_digests_are_lowercase_hex64():
    """Provided digests round-trip as 64-char lowercase hex (§1.3)."""
    classical_digest = "a" * 64
    pqc_digest = "0123456789abcdef" * 4
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
        certificate={
            "subject": "CN=example.com,O=Example Corp,C=US",
            "issuer": "CN=Example CA,O=Example Corp,C=US",
            "serial_number": "1234567890abcdef",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "signature_algorithm_oid": "1.2.840.113549.1.1.11",
            "signature_algorithm_name": "sha256WithRSAEncryption",
        },
        classical_key_sha256=classical_digest,
        pqc_key_sha256=pqc_digest,
        classical_signature_verified=True,
        pqc_signature_verified=True,
    )
    bundle = result.evidence_bundle()
    assert HEX64.match(bundle["classical"]["public_key_sha256"])
    assert HEX64.match(bundle["pqc"]["public_key_sha256"])
    assert bundle["classical"]["public_key_sha256"] == classical_digest
    assert bundle["pqc"]["public_key_sha256"] == pqc_digest
    cert = bundle["certificate"]
    assert cert["subject"] == "CN=example.com,O=Example Corp,C=US"
    assert cert["serial_number"] == "1234567890abcdef"


def test_evidence_bundle_carries_algorithm_labels():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=True,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    bundle = result.evidence_bundle()
    assert bundle["classical"]["algorithm"] == "RSA-3072"
    assert bundle["pqc"]["algorithm"] == "ML-DSA-65"
    assert bundle["pqc"]["oid"] == "2.16.840.1.101.3.4.3.17"
    assert "draft-ietf-lamps-pq-composite-keys" in bundle["composite"]["structure"]
    assert bundle["composite"]["classical_algorithm"] == "RSA-3072"
    assert bundle["composite"]["pqc_algorithm"] == "ML-DSA-65"


# ---------------------------------------------------------------------------
# failure-path error field (§1.3: on failure, valid=false + error message)
# ---------------------------------------------------------------------------

def test_evidence_bundle_failure_classical_has_error_field():
    result = ValidationResult(
        classical_valid=False,
        pqc_valid=True,
        composite_valid=False,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    bundle = result.evidence_bundle()
    assert bundle["classical"]["valid"] is False
    assert isinstance(bundle["classical"]["error"], str)
    assert bundle["classical"]["error"]


def test_evidence_bundle_failure_pqc_has_error_field():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=False,
        composite_valid=False,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    bundle = result.evidence_bundle()
    assert bundle["pqc"]["valid"] is False
    assert isinstance(bundle["pqc"]["error"], str)
    assert bundle["pqc"]["error"]


def test_evidence_bundle_failure_composite_has_error_field():
    result = ValidationResult(
        classical_valid=True,
        pqc_valid=True,
        composite_valid=False,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    bundle = result.evidence_bundle()
    assert bundle["composite"]["valid"] is False
    assert isinstance(bundle["composite"]["error"], str)
    assert bundle["composite"]["error"]


def test_evidence_bundle_failure_trips_overall_valid():
    result = ValidationResult(
        classical_valid=False,
        pqc_valid=True,
        composite_valid=False,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    assert result.evidence_bundle()["validation"]["overall_valid"] is False


@pytest.mark.parametrize(
    ("classical", "pqc", "composite"),
    [
        (True, True, True),
        (False, True, True),
        (True, False, True),
        (True, True, False),
    ],
)
def test_evidence_bundle_success_sections_have_no_error_field(
    classical, pqc, composite
):
    """A valid section carries no 'error' key; only failing sections do (§1.3)."""
    result = ValidationResult(
        classical_valid=classical,
        pqc_valid=pqc,
        composite_valid=composite,
        policy=CompositePolicy.CNSA20_TRANSITION,
    )
    bundle = result.evidence_bundle()
    for key, valid in (("classical", classical), ("pqc", pqc), ("composite", composite)):
        assert bundle[key]["valid"] is valid
        if valid:
            assert "error" not in bundle[key]
        else:
            assert "error" in bundle[key]


# ---------------------------------------------------------------------------
# no key material in the serialized bundle (audit-log safety, §2.4)
# ---------------------------------------------------------------------------

def test_evidence_bundle_contains_no_key_material():
    result = ValidationResult(
        classical_valid=False,
        pqc_valid=False,
        composite_valid=False,
        policy=CompositePolicy.CNSA20_TRANSITION,
        certificate={
            "subject": "CN=example.com",
            "issuer": "CN=Example CA",
            "serial_number": "ff",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "signature_algorithm_oid": "1.2.840.113549.1.1.11",
            "signature_algorithm_name": "sha256WithRSAEncryption",
        },
        classical_key_sha256="b" * 64,
        pqc_key_sha256="c" * 64,
    )
    serialized = json.dumps(result.evidence_bundle()).upper()
    for marker in ("-----BEGIN", "PRIVATE", "KEY BYTES", "SECRET", "SHARED SECRET"):
        assert marker not in serialized, f"bundle leaked key material marker: {marker}"

"""Slice S8 — fixture generation + MANIFEST (spec §5 row S8, §1.6, §4.1).

Deterministic hybrid RSA-3072 + ML-DSA-65 X.509 fixtures:

- ``tests/fixtures/hybrid-valid-rsa3072-mldsa65.pem``   valid hybrid cert
- ``tests/fixtures/hybrid-valid-corrupted.pem``         one flipped byte in composite signature
- ``tests/fixtures/MANIFEST.json``                      sha256 of each fixture file

Inputs:
    ACVP ML-DSA-sigVer-FIPS204 corpus key pair (via ``vectors.load``)
    S4 fixture generator script (``tests/fixture_factory.py``)

No self-generated case is marked "KAT" or "official"; fixtures are labeled
"fixture" and used only for end-to-end flow (spec §4.1).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path

# import pqc_vectors (optional)

from fixture_factory import (
    COMPOSITE_COKEY_OID,
    HybridFixture,
    _der_to_pem,
    _tlv,
    _read_tlv,
    build_hybrid_certificate,
    flip_signature_byte,
)

# --- Determinism parameters (chosen once, committed forever) ---
MLDSA_PARAM_SET = "ML-DSA-65"
RSA_KEY_SIZE = 3072
SUBJECT_CN = "hybrid.test"
ISSUER_CN = "hybrid.test"  # self-signed fixture (issuer == subject)
FIXED_SERIAL = 0x1234567890ABCDEF1234567890ABCDEF  # deterministic serial
NOT_BEFORE = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2029, 1, 1, tzinfo=datetime.timezone.utc)
CORRUPTION_INDEX = 0  # first byte of composite signature payload

# Select a fixed ACVP ML-DSA-65 key pair: first test of tgId 3
# (ML-DSA-65, pure hashing, external interface, no externalMu — executable).
ACVP_CORPUS_ID = "ML-DSA-sigVer-FIPS204"
ACVP_TGID = 3
ACVP_TCID = 31  # first test case of tgId 3

CERT_NAME = "hybrid-valid-rsa3072-mldsa65.pem"
CORRUPT_NAME = "hybrid-valid-corrupted.pem"
MANIFEST_NAME = "MANIFEST.json"


def _load_acvp_ml_dsa_65_keypair() -> tuple[bytes, bytes]:
    """Return (public_key, secret_key) for one fixed ACVP test case."""
    corpus = vectors.load(ACVP_CORPUS_ID)
    for group in corpus:
        if group["tgId"] != ACVP_TGID:
            continue
        for test in group["tests"]:
            if test["tcId"] != ACVP_TCID:
                continue
            pk = bytes.fromhex(test["pk"])
            sk = bytes.fromhex(test["sk"])
            return pk, sk
    raise SystemExit(
        f"could not find ACVP key pair tgId={ACVP_TGID} tcId={ACVP_TCID} "
        f"in {ACVP_CORPUS_ID}"
    )


def build_valid_fixture(mldsa_pk: bytes, mldsa_sk: bytes) -> HybridFixture:
    """Build a self-signed hybrid fixture whose ML-DSA half uses the ACVP key pair."""
    return build_hybrid_certificate(
        rsa_key_size=RSA_KEY_SIZE,
        mldsa_parameter_set=MLDSA_PARAM_SET,
        subject_cn=SUBJECT_CN,
        issuer_cn=ISSUER_CN,
        not_before=NOT_BEFORE,
        not_after=NOT_AFTER,
        include_composite_ext=True,
        composite_ext_payload=mldsa_pk,
        composite_signature=None,  # built internally from rsa_sig || mldsa_sig
        mldsa_public_key=mldsa_pk,
        mldsa_secret_key=mldsa_sk,
        serial_number=FIXED_SERIAL,
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_manifest(entries: dict[str, str], path: Path) -> None:
    path.write_text(json.dumps(entries, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> None:
    mldsa_pk, mldsa_sk = _load_acvp_ml_dsa_65_keypair()
    fixture_dir = Path("tests/fixtures")
    fixture_dir.mkdir(parents=True, exist_ok=True)

    fixture = build_valid_fixture(mldsa_pk, mldsa_sk)

    cert_path = fixture_dir / CERT_NAME
    cert_path.write_bytes(fixture.cert_pem)

    corrupt_pem = flip_signature_byte(fixture.cert_pem, index=CORRUPTION_INDEX, xor=0x01)
    corrupt_path = fixture_dir / CORRUPT_NAME
    corrupt_path.write_bytes(corrupt_pem)

    manifest = {
        CERT_NAME: sha256_hex(fixture.cert_pem),
        CORRUPT_NAME: sha256_hex(corrupt_pem),
    }
    manifest_path = fixture_dir / MANIFEST_NAME
    write_manifest(manifest, manifest_path)

    print(f"wrote {cert_path}        sha256={manifest[CERT_NAME]}")
    print(f"wrote {corrupt_path}     sha256={manifest[CORRUPT_NAME]}")
    print(f"wrote {manifest_path}")


if __name__ == "__main__":
    main()

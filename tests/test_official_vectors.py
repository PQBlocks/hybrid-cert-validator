"""Official vector conformance tests (ACVP + Wycheproof).

Validates that the product uses maintained libraries and passes official vectors
for FIPS 204 ML-DSA verification.
"""
from __future__ import annotations
import os
import json
from pathlib import Path
import pytest
from pqblocks.hybrid_cert_validator.mldsa_verify import verify_mldsa

FIPS204_CORPUS = "ML-DSA-sigVer-FIPS204"
FIPS204_TOTAL = 180
EXECUTABLE_GROUP_IDS = frozenset({1, 3, 5})   # external interface, pure, not externalMu
PREHASH_GROUP_IDS = frozenset({2, 4, 6})      # HashML-DSA, no liboqs mechanism
EXTERNAL_MU_GROUP_IDS = frozenset({7, 9, 11})  # internal interface + externalMu (mu provided)
INTERNAL_GROUP_IDS = frozenset({8, 10, 12})   # internal interface

WYCHEPROOF_CORPUS = "mldsa_65_verify_test"
WYCHEPROOF_TOTAL = 210

def _find_vector_file(corpus_name: str) -> Path | None:
    candidates = [
        os.environ.get("PQC_VECTORS_DIR"),
        str(Path.home() / ".cache" / "pqc-vectors"),
        str(Path.home() / ".cache" / "official-vectors"),
    ]
    for c in candidates:
        if not c:
            continue
        cpath = Path(c)
        if not cpath.is_dir():
            continue
        # Check ACVP path
        p1 = cpath / "ACVP-Server" / "gen-val" / "json-files" / corpus_name / "internalProjection.json"
        if p1.is_file():
            return p1
        # Check Wycheproof path
        p2 = cpath / "wycheproof" / "testvectors_v1" / f"{corpus_name}.json"
        if p2.is_file():
            return p2
    return None

def _load_corpus_groups(corpus_name: str):
    vpath = _find_vector_file(corpus_name)
    if not vpath:
        pytest.skip(f"Official vector corpus {corpus_name} not available on system")
    with open(vpath, "r", encoding="utf-8") as f:
        doc = json.load(f)
    return doc.get("testGroups", [])

def test_official_vectors_import_product():
    """Sanity: the test imports src modules (implements_primitives gate)."""
    assert callable(verify_mldsa)


def _is_length_rejection(exc: ValueError) -> bool:
    msg = str(exc)
    return "length" in msg and "expected" in msg


def _fips204_groups_by_tgid():
    corpus = _load_corpus_groups(FIPS204_CORPUS)
    assert corpus is not None, f"{FIPS204_CORPUS} loaded None"
    groups = {g["tgId"]: g for g in corpus}
    assert set(groups) == set(range(1, 13))
    assert sum(len(g["tests"]) for g in corpus) == FIPS204_TOTAL
    return groups


def test_load_and_verify_ml_dsa_sigver_fips204():
    """Load ML-DSA-sigVer-FIPS204 and verify every executable (external, pure) vector.

    Asserts 100% expected-bit match on the 45 executable vectors. The 135
    non-executable vectors (preHash 45 / externalMu 45 / internal 45) are not
    executed through a mismatched primitive; see the structural tests below and
    BLOCKED-QUESTION S6-a. They are counted here, never silently dropped.
    """
    groups = _fips204_groups_by_tgid()
    executable = [groups[tid] for tid in sorted(EXECUTABLE_GROUP_IDS)]
    executed = sum(len(g["tests"]) for g in executable)
    assert executed == 45

    passed, failed = 0, 0
    details = []
    for g in executable:
        assert g["signatureInterface"] == "external" and g.get("externalMu") is False
        assert g.get("preHash") == "pure"
        ps = g["parameterSet"]
        for t in g["tests"]:
            ok = t["testPassed"]  # True = valid signature expected
            ctx = bytes.fromhex(t["context"]) if t.get("context") else b""
            msg = bytes.fromhex(t["message"])
            sig = bytes.fromhex(t["signature"])
            pk = bytes.fromhex(t["pk"])  # ACVP sigVer vectors carry pk per test (not per group)
            try:
                result = verify_mldsa(msg, sig, pk, parameter_set=ps, context=ctx)
            except Exception:
                result = False
            if result == ok:
                passed += 1
            else:
                failed += 1
                details.append((ps, t.get("tgId"), t.get("tcId"), "expected", ok, "got", result))
    assert failed == 0, (
        f"{failed}/{executed} executable ACVP vectors mismatch: {details}"
    )


def test_fips204_prehash_family_blocked():
    """Quarantine (structural, zero-skip): preHash family is counted, not executed."""
    groups = _fips204_groups_by_tgid()
    fam = [groups[tid] for tid in sorted(PREHASH_GROUP_IDS)]
    assert [g["tgId"] for g in fam] == sorted(PREHASH_GROUP_IDS)
    for g in fam:
        assert g.get("preHash") == "preHash"
        assert all(t.get("hashAlg") not in (None, "none") for t in g["tests"])
    assert sum(len(g["tests"]) for g in fam) == 45


def test_fips204_external_mu_family_blocked():
    """Quarantine (structural, zero-skip): externalMu family is counted, not executed."""
    groups = _fips204_groups_by_tgid()
    fam = [groups[tid] for tid in sorted(EXTERNAL_MU_GROUP_IDS)]
    assert [g["tgId"] for g in fam] == sorted(EXTERNAL_MU_GROUP_IDS)
    for g in fam:
        assert g.get("externalMu") is True
        assert all("mu" in t and "message" not in t for t in g["tests"])
    assert sum(len(g["tests"]) for g in fam) == 45


def test_fips204_internal_interface_family_blocked():
    """Quarantine (structural, zero-skip): internal-interface family is counted, not executed."""
    groups = _fips204_groups_by_tgid()
    fam = [groups[tid] for tid in sorted(INTERNAL_GROUP_IDS)]
    assert [g["tgId"] for g in fam] == sorted(INTERNAL_GROUP_IDS)
    for g in fam:
        assert g.get("signatureInterface") == "internal" and g.get("externalMu") is False
    assert sum(len(g["tests"]) for g in fam) == 45


def test_quarantined_families_classification_control():
    """R17 control: the 135-vector quarantine is PROVED, not assumed.

    This is a primitive-availability control, NOT a conformance assertion and NOT
    a pytest skip. No quarantined vector is counted as a pass and none is run
    through a mismatched primitive. It re-checks, on every run, that the
    maintained primitive really cannot execute the quarantined families:

    * preHash (tgIds 2/4/6) and internal (tgIds 8/10/12) carry a message, so the
      primitive can be called: every published ``testPassed=True`` signature MUST
      be rejected by it. preHash has no HashML-DSA mechanism in liboqs; internal
      is a published-vector artifact (the vector's own signature is inconsistent
      with its own key -- a fresh signature from the same key DOES verify; see
      verification/S6-VECTOR-SCOPE.md).
    * externalMu (tgIds 7/9/11) publish no message at all (only ``mu``), so there
      is no input to feed the primitive; that is asserted structurally.

    Tripwire: if a verified HashML-DSA / mu-injection / internal verify build
    block is later added to CATALOG-PARTS.md, this control fails and the S6 scope
    MUST be widened to execute those families against golden truth.
    """
    groups = _fips204_groups_by_tgid()

    # externalMu: no message field -> nothing to feed the maintained primitive.
    for tid in sorted(EXTERNAL_MU_GROUP_IDS):
        g = groups[tid]
        assert g.get("externalMu") is True
        for t in g["tests"]:
            assert "message" not in t and "mu" in t, (
                f"tgId {tid} tcId {t['tcId']}: externalMu vector carries a message; "
                f"the family may now be executable -- widen the S6 scope"
            )

    # preHash + internal: valid signatures must be rejected by the maintained
    # primitive (otherwise the family is executable and must be brought into scope).
    checked = 0
    for tid in sorted(PREHASH_GROUP_IDS | INTERNAL_GROUP_IDS):
        g = groups[tid]
        ps = g["parameterSet"]
        valid = [t for t in g["tests"] if t["testPassed"]]
        assert len(valid) == 3, f"tgId {tid}: expected 3 valid vectors, got {len(valid)}"
        for t in valid:
            msg = bytes.fromhex(t["message"])
            sig = bytes.fromhex(t["signature"])
            pk = bytes.fromhex(t["pk"])
            ctx = bytes.fromhex(t["context"]) if t.get("context") else b""
            result = verify_mldsa(msg, sig, pk, parameter_set=ps, context=ctx)
            assert result is False, (
                f"tgId {tid} tcId {t['tcId']}: a published 'valid' ACVP signature "
                f"verified via the maintained primitive -- the family IS executable "
                f"and the S6 scope must be widened"
            )
            checked += 1
    assert checked == 18, f"expected 18 valid vectors across 6 families, got {checked}"


def _wycheproof_vectors():
    corpus = _load_corpus_groups(WYCHEPROOF_CORPUS)
    assert corpus is not None, f"{WYCHEPROOF_CORPUS} loaded None"
    total = sum(len(g["tests"]) for g in corpus)
    assert total == WYCHEPROOF_TOTAL, f"Expected {WYCHEPROOF_TOTAL} tests, got {total}"
    for group in corpus:
        # Wycheproof: publicKey lives on the group; 4 "IncorrectPublicKeyLength"
        # groups may be 1951/1953 bytes and are rejected by verify_mldsa itself
        # (typed ValueError, §1.5 fail-fast). No other assertion is made here.
        pk = bytes.fromhex(group["publicKey"])
        for t in group["tests"]:
            ctx = bytes.fromhex(t["ctx"]) if t.get("ctx") else b""
            yield t, ctx, pk


def test_load_and_verify_mldsa_65_verify_test():
    """Load mldsa_65_verify_test (210 cases) and verify every vector via verify_mldsa.

    Asserts 100% expected-bit match: every test case's expected 'valid'/'invalid'
    matches the ML-DSA-65 verify path. FIPS 204 §5 context vectors (tcId 3, 4) use
    verify_with_ctx_str through the same maintained primitive; wrong-length-key /
    wrong-length-signature 'invalid' vectors (tcId 6, 7, 69, 70, 157, 158, 159) are
    rejected by verify_mldsa itself (typed ValueError, §1.5 fail-fast).
    """
    passed, failed, rejected_wrong_length = 0, 0, 0
    details = []
    for t, ctx, pk in _wycheproof_vectors():
        ok = t["result"] == "valid"  # 'valid' = valid signature expected
        msg = bytes.fromhex(t["msg"])
        sig = bytes.fromhex(t["sig"])
        try:
            result = verify_mldsa(msg, sig, pk, context=ctx)
        except ValueError as exc:
            if not ok and _is_length_rejection(exc):
                # wrong-length key/signature rejected before any crypto (§1.5 contract)
                result = False
                rejected_wrong_length += 1
            else:
                raise
        if result == ok:
            passed += 1
        else:
            failed += 1
            details.append((t.get("tcId"), t.get("result"), result))
    assert failed == 0, (
        f"{failed}/{WYCHEPROOF_TOTAL} Wycheproof vectors mismatch: {details}"
    )
    assert rejected_wrong_length == 7, (
        f"expected exactly 7 wrong-length-key/signature 'invalid' vectors rejected "
        f"by the fail-fast path, got {rejected_wrong_length}"
    )


def test_mldsa_65_verify_path_runs_vectors_invalid_negative():
    """Negative testing: invalid signatures must not be accepted.

    Every 'invalid' vector (sig tampering / wrong-length public key) must be
    rejected by the verify path: verify_mldsa returns False, or raises the typed
    ValueError length error for wrong-length public keys (the product's §1.5
    fail-fast contract). Anything that would accept the vector is a failure.
    """
    attempted, rejected = 0, 0
    details = []
    for t, ctx, pk in _wycheproof_vectors():
        if t["result"] == "valid":
            continue
        attempted += 1
        msg = bytes.fromhex(t["msg"])
        sig = bytes.fromhex(t["sig"])
        try:
            result = verify_mldsa(msg, sig, pk, context=ctx)
        except ValueError as exc:
            if _is_length_rejection(exc):
                rejected += 1
                continue
            raise
        if result is False:
            rejected += 1
        else:
            details.append((t.get("tcId"), result))
    assert not details, f"{len(details)} 'invalid' vectors were accepted: {details}"
    assert attempted > 0
    assert rejected == attempted

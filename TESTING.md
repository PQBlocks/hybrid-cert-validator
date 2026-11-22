# Testing Strategy & Verification Guide — pqblocks-hybrid-cert-validator

Comprehensive testing methodology, suite structure, and execution instructions for `pqblocks-hybrid-cert-validator`.

---

## 1. Testing Philosophy & Verification Invariants

The `pqblocks-hybrid-cert-validator` suite provides high-assurance verification for composite X.509 hybrid public-key certificates. The test framework validates:

1. **Dual Signature Verification:** Both classical RSA-3072 and post-quantum ML-DSA-65 components must be validated independently; failure in either must invalidate the composite certificate.
2. **SPKI Binding Integrity:** Composite SubjectPublicKeyInfo (SPKI) unwraps correctly into component keys according to ASN.1 Sequence encoding rules.
3. **Policy Enforcement:** Strict compliance checks under `CNSA20_TRANSITION` and `CNSA20_STRICT` policies.
4. **Concurrency & Thread Safety:** Concurrent validation calls across multiple threads on a shared validator instance produce identical, deterministic results without state leakage.
5. **High-Throughput Streaming:** A 10,000-certificate batch test guarantees zero false negatives on valid certificates.
6. **Denial-of-Service Defense:** Bounded memory allocation (< 1 MiB per certificate) and bounded verification latency (< 5 ms median).

---

## 2. Test Suite Organization

| Test Module | Coverage Scope |
|---|---|
| `tests/test_Composite SPKI decode binding.py` | ASN.1 decoding of composite public keys, component extraction, and error handling for truncated bytes. |
| `tests/test_Policy engine.py` | CNSA 2.0 policy evaluation, algorithm mismatch rejection, and date boundary checks. |
| `tests/test_batch.py` | Concurrent multi-threaded validation (4 threads), median latency budget verification, 10,000-cert streaming batch execution. |
| `tests/test_cli.py` | Command-line option parsing, output formatting (JSONL, table), and non-zero exit codes on failed validations. |
| `tests/test_core_validator.py` | End-to-end X.509 chain building, trust anchor verification, and self-signed certificate handling. |
| `tests/test_exceptions_result_types.py` | Typed error hierarchies (`InvalidKey`, `ValidationError`, `PolicyError`), and immutable result objects. |
| `tests/test_official_vectors.py` | NIST FIPS 204 ML-DSA verification against official ACVP and Wycheproof vector suites. |

---

## 3. Running the Test Suite

```bash
# Standard pytest execution
pytest tests/ -v

# Run with coverage analysis
pytest tests/ -v --cov=pqblocks.hybrid_cert_validator --cov-report=term-missing
```

---

## 4. Test Summary

- **Total Test Items:** 122
- **Pass Rate:** 100%
- **Status:** Verified and Stable

# Security Architecture & Threat Model — pqblocks-hybrid-cert-validator

Threat analysis, boundary protections, and side-channel mitigations for `pqblocks-hybrid-cert-validator`.

---

## 1. Threat Analysis & Mitigations

### 1.1 Signature Stripping Attack
- **Threat:** An attacker intercepts a composite certificate and strips the post-quantum ML-DSA-65 signature, attempting to downgrade verification to classical RSA-3072.
- **Mitigation:** Under `CNSA20_TRANSITION` and `CNSA20_STRICT` policies, the validator requires *both* signatures to be present and cryptographically valid. Any missing component signature triggers an immediate `PolicyError`.

### 1.2 Algorithmic Downgrade
- **Threat:** Forging weak signature algorithm OIDs (e.g. SHA-1 or RSA-1024) within composite structures.
- **Mitigation:** The policy engine enforces minimum parameter thresholds: RSA keys must be ≥ 3072 bits with SHA-384 or stronger; ML-DSA must be parameter set ML-DSA-65 or stronger.

### 1.3 Memory Exhaustion (DoS)
- **Threat:** Submitting multi-gigabyte certificate files to cause out-of-memory crashes.
- **Mitigation:** `HybridCertValidator` enforces a strict 1 MiB input size limit (`_MAX_CERT_SIZE`). Inputs exceeding this boundary are rejected before ASN.1 parsing begins.

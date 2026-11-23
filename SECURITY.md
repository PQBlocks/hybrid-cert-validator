# Security Policy — pqblocks-hybrid-cert-validator

## Supported Versions

Security maintenance and vulnerability updates are provided for:

| Version | Supported | Notes |
|---|:---:|---|
| `0.1.x` | **Yes** | Stable active track. |

---

## Reporting a Vulnerability

If you identify a security defect, signature verification bypass, or parsing flaw in `pqblocks-hybrid-cert-validator`, please disclose it through:

### 1. GitHub Security Advisory (Preferred)
Open a private advisory report:  
👉 **[https://github.com/PQBlocks/hybrid-cert-validator/security/advisories/new](https://github.com/PQBlocks/hybrid-cert-validator/security/advisories/new)**

### 2. Direct Author Contact
- **Author:** Govind Dubey (`govinddubeycse+pqblocks@gmail.com`)
- **Issues:** [https://github.com/PQBlocks/hybrid-cert-validator/issues](https://github.com/PQBlocks/hybrid-cert-validator/issues)

Please avoid posting unredacted exploit certificates or proof-of-concept exploits in public issue discussions.

---

## Remediation Process

1. **Acknowledgment:** Initial response provided within **48 hours**.
2. **Analysis:** Cryptographic validation and severity rating determined within **5 business days**.
3. **Patch Preparation:** Security fix authored in a private branch with corresponding negative regression tests.
4. **Public Release:** Release tagged and advisory published within **30 days**.

---

## Scope & Verification Invariants

This policy applies to certificate parsing, SPKI unwrapping, and policy enforcement in `src/pqblocks/hybrid_cert_validator/`.
Underlying classical signature checks rely on `cryptography`, and post-quantum ML-DSA checks rely on `liboqs-python`.
Architectural threat models and boundary defenses are documented in [SECURITY_NOTES.md](SECURITY_NOTES.md).

# pqblocks-hybrid-cert-validator

[![Status: Stable](https://img.shields.io/badge/status-Stable-059669.svg)](https://pqblocks.github.io)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python: >=3.10](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)](https://pypi.org/project/pqblocks-hybrid-cert-validator/)

High-assurance composite X.509 hybrid certificate validator enforcing **NSA CNSA 2.0** transition and strict policies (**RSA-3072 + ML-DSA-65**) per **draft-ietf-lamps-pq-composite-keys §5**.

Part of the **PQBlocks** post-quantum suite. Maintained by **Govind Dubey** and The PQBlocks Authors under the Apache-2.0 license.

---

## Overview

As enterprise PKI estates transition toward post-quantum cryptography, hybrid public-key certificates allow systems to achieve quantum resistance while preserving backward compatibility with classical validators. Under IETF composite key specifications, a single certificate binds both a classical public key (such as RSA-3072) and a post-quantum public key (such as ML-DSA-65).

`pqblocks-hybrid-cert-validator` validates composite X.509 certificates, unwraps Composite SPKI structures, verifies dual digital signatures, and applies automated compliance policies against NSA CNSA 2.0 transition requirements.

---

## Key Features

- **IETF Composite Standard:** Compliant with `draft-ietf-lamps-pq-composite-keys §5` and `draft-ietf-lamps-composite-signatures`.
- **Dual Signature Verification:** Validates both classical (RSA-3072 / SHA-384) and post-quantum (ML-DSA-65) component signatures.
- **CNSA 2.0 Policy Engine:** Supports `CNSA20_TRANSITION` (dual verification) and `CNSA20_STRICT` (mandatory post-quantum requirements).
- **High-Throughput Batch Processing:** Validates >10,000 certificates in streaming workflows with zero false negatives and <5ms median verification budget.
- **Thread-Safe & Stateless:** Read-only validator instances can be safely shared across concurrent execution threads.
- **CLI & Machine-Readable Output:** Command-line tool `pqblocks-hybrid-cert-validate` produces human-readable tables and JSON lines (JSONL).

---

## Installation

Install via pip:

```bash
pip install pqblocks-hybrid-cert-validator
```

---

## CLI Usage

```bash
# Validate a single composite certificate against CNSA 2.0 transition policy
pqblocks-hybrid-cert-validate cert.pem --policy cnsa20-transition

# Validate a batch directory and output findings to JSONL
pqblocks-hybrid-cert-validate /path/to/certs/ --policy cnsa20-strict --output jsonl > results.jsonl
```

---

## Python API Quickstart

```python
from pqblocks.hybrid_cert_validator import (
    HybridCertValidator,
    CompositePolicy,
    ValidationResult,
)

# Initialize validator with CNSA 2.0 Transition Policy
validator = HybridCertValidator(policy=CompositePolicy.CNSA20_TRANSITION)

with open("hybrid_cert.pem", "rb") as f:
    cert_pem = f.read()

# Validate certificate with optional trust anchors
result: ValidationResult = validator.validate(cert_pem)

if result.is_valid:
    print(f"Certificate compliant! Classical: {result.classical_valid}, PQC: {result.pqc_valid}")
else:
    print(f"Validation failed: {result.errors}")
```

---

## API Reference

The primary module is `pqblocks.hybrid_cert_validator`.

### 1. `HybridCertValidator`

| Method | Parameters | Returns | Description |
|---|---|---|---|
| `__init__(policy)` | `policy: CompositePolicy` | `None` | Initialize validator with specified compliance policy. |
| `validate(cert_bytes, trust_anchors=None)` | `cert_bytes: bytes, trust_anchors: Optional[List[bytes]]` | `ValidationResult` | Validate an X.509 composite certificate. Thread-safe and read-only. |

---

### 2. Batch Processing (`batch.py`)

| Function | Parameters | Returns | Description |
|---|---|---|---|
| `validate_batch(cert_dir, trust_anchors=None)` | `cert_dir: Path, trust_anchors: Optional[List[bytes]]` | `Iterator[Tuple[str, dict]]` | Stream validation results for all `.pem` files in a directory. |
| `write_batch_jsonl(cert_dir, out_path, trust_anchors=None)` | `cert_dir: Path, out_path: Path, ...` | `None` | Write streaming validation evidence directly to a JSONL file. |

---

### 3. Policies (`CompositePolicy`)

| Policy Name | Description |
|---|---|
| `CNSA20_TRANSITION` | Requires valid RSA-3072 + ML-DSA-65 signatures during the quantum transition period. |
| `CNSA20_STRICT` | Disallows deprecated classical-only certificates; strictly mandates post-quantum dual binding. |
| `ALLOW_ALL` | Diagnostic policy that parses and reports on all composite structures without rejection. |

---

## Testing & Verification

Run tests with pytest:

```bash
pytest tests/ -v
```

See **[TESTING.md](TESTING.md)** and **[VERIFICATION_REPORT.md](VERIFICATION_REPORT.md)** for detailed audit evidence and performance budgets.

---

## Author & Maintainers

- **Govind Dubey** ([govinddubeycse@gmail.com](mailto:govinddubeycse@gmail.com))
- **The PQBlocks Authors** ([https://github.com/PQBlocks](https://github.com/PQBlocks))

---

## License

Licensed under the Apache License, Version 2.0. See **[LICENSE](LICENSE)** and **[NOTICE](NOTICE)**.

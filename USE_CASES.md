# Practical Use Cases & Integration Patterns — pqblocks-hybrid-cert-validator

Integration recipes for `pqblocks-hybrid-cert-validator`.

---

## 1. Automated Web Server Certificate Compliance Audit

Audit an Apache or NGINX TLS certificate directory during deployment:

```python
from pathlib import Path
from pqblocks.hybrid_cert_validator.batch import validate_batch

cert_dir = Path("/etc/ssl/certs")
findings = []

for cert_path, report in validate_batch(cert_dir):
    if not report["composite"]["valid"]:
        findings.append((cert_path, report["composite"]["error"]))

if findings:
    print(f"Non-compliant certificates detected: {len(findings)}")
    for p, err in findings:
        print(f" - {p}: {err}")
else:
    print("All certificates comply with CNSA 2.0 composite policies.")
```

---

## 2. In-Process Gateway / Reverse Proxy Verification

Validate composite certificates during TLS client authentication:

```python
from pqblocks.hybrid_cert_validator import HybridCertValidator, CompositePolicy

validator = HybridCertValidator(policy=CompositePolicy.CNSA20_TRANSITION)

def verify_client_certificate(peer_cert_pem: bytes) -> bool:
    res = validator.validate(peer_cert_pem)
    return res.is_valid
```

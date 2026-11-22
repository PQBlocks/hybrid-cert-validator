"""Vendored OIDs for composite hybrid certificates.

This module provides the dotted-decimal OID values used for the
RSA-SHA256 + ML-DSA-65 composite profile, with source comments for
auditability.

Sources per spec §2 / §7 and official standards:
- RSA-SHA256: id-sha256WithRSAEncryption
  - Source: PKCS #1 v2.2 / RFC 8017 Section 8.2
  - dotted-decimal: 1.2.840.113549.1.1.11
- ML-DSA-65: id-mldsa65
  - Source: FIPS 204 (Final, 2024-08-13) Section 6.1; pyca/cryptography _OID_NAMES
  - dotted-decimal: 2.16.840.1.101.3.4.3.18

The two component OIDs are provided for composition in hybrid
certificate contexts per draft-ietf-lamps-pq-composite-keys §5.
"""
from __future__ import annotations


OID_RSA_SHA256 = "1.2.840.113549.1.1.11"
"""RSA-SHA256 signature algorithm OID (sha256WithRSAEncryption).

Source: PKCS #1 v2.2 / RFC 8017 Section 8.2.
Reference: cryptography hazmat `_OID_NAMES` registry.
"""


OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
"""ML-DSA-65 signature algorithm OID.

Source: FIPS 204 (final, 2024-08-13) Table 6; cryptography
hazmat `_OID_NAMES` maps ML-DSA-65 -> 2.16.840.1.101.3.4.3.18.
Reference: NIST FIPS 204 and pyca/cryptography registry.
"""
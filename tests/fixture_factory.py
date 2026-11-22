"""Test fixture factory for hybrid RSA + ML-DSA-65 certificates.

S4 slice tooling (spec §1.6, §3, §5: "happy path with S4-generated fixtures").
Every certificate built here is a self-contained, self-signed-anchor hybrid
certificate whose structure is defined by this module, NOT by any external
draft: pyca/cryptography cannot build or parse a draft-ietf-lamps-pq-composite
SPKI natively, so the fixture carries

- SubjectPublicKeyInfo: plain RSA (2048 or 3072) — the classical chain pyca
  verifies (spec §1, §2: classical floor RSA-3072).
- An X.509 v3 extension with OID 2.16.840.1.114027.80.5.1.1 (this lane's
  private composite arc, documented here; it is NOT a registered IANA arc)
  whose value is the raw ML-DSA-65 (or ML-DSA-44) public key bytes.
- signatureValue: concatenation [RSA signature (rsa_bits/8 bytes)] ||
  [ML-DSA signature (3309 bytes for ML-DSA-65)]. Both halves are fixed-size
  under CNSA 2.0, which makes the split unambiguous; auditors should note
  this is a fixture format, not a standards-track encoding.

Fixtures are generated on the fly (keys are random); nothing is committed as
"official" KAT material. Fixtures are labeled "fixture" only.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from cryptography.x509 import UnrecognizedExtension

from pqc_wireformat import generate_mldsa_keypair, sign_mldsa

COMPOSITE_COKEY_OID = x509.ObjectIdentifier("2.16.840.1.114027.80.5.1.1")


@dataclass
class HybridFixture:
    cert_pem: bytes
    rsa_key: rsa.RSAPrivateKey
    mldsa_parameter_set: str
    mldsa_public_key: bytes
    mldsa_secret_key: bytes
    not_before: datetime.datetime
    not_after: datetime.datetime


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _read_tlv(der: bytes, offset: int) -> tuple[int, int, int]:
    """Return (tag, header_len, total_len) for the TLV at offset."""
    tag = der[offset]
    i = offset + 1
    first = der[i]
    i += 1
    if first & 0x80:
        n_len = first & 0x7F
        length = int.from_bytes(der[i : i + n_len], "big")
        header = 2 + n_len
    else:
        length = first
        header = 2
    return tag, header, header + length


def splice_composite_signature(cert_der: bytes, composite_signature: bytes) -> bytes:
    """Replace the signatureValue of a DER Certificate with composite bytes.

    The outer structure is SEQUENCE { tbsCertificate, signatureAlgorithm,
    signatureValue BIT STRING }. We parse the three top-level elements and
    re-wrap with a new BIT STRING. TBS is left byte-identical so the RSA
    signature over it stays valid.
    """
    tag, header, _ = _read_tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("not a Certificate SEQUENCE")
    pos = header
    _, h1, total1 = _read_tlv(cert_der, pos)
    tbs = cert_der[pos : pos + total1]
    pos += total1
    _, h2, total2 = _read_tlv(cert_der, pos)
    sig_alg = cert_der[pos : pos + total2]
    pos += total2
    _, h3, total3 = _read_tlv(cert_der, pos)
    # signatureValue is a BIT STRING: re-wrap with composite payload
    bit_string = _tlv(0x03, b"\x00" + composite_signature)
    body = tbs + sig_alg + bit_string
    return _tlv(0x30, body)


def build_hybrid_certificate(
    *,
    rsa_key_size: int = 3072,
    mldsa_parameter_set: str = "ML-DSA-65",
    subject_cn: str = "hybrid.test",
    issuer_cn: Optional[str] = None,  # defaults to self-signed
    not_before: Optional[datetime.datetime] = None,
    not_after: Optional[datetime.datetime] = None,
    include_composite_ext: bool = True,
    composite_ext_payload: Optional[bytes] = None,
    composite_signature: Optional[bytes] = None,
    classical: str = "rsa",
    mldsa_public_key: Optional[bytes] = None,
    mldsa_secret_key: Optional[bytes] = None,
    serial_number: Optional[int] = None,
) -> HybridFixture:
    """Build a hybrid fixture certificate.

    composite_signature: full replacement for signatureValue payload
        (RSA sig || ML-DSA sig). Default: correctly computed composite
        signature.
    composite_ext_payload: raw bytes for the composite co-key extension.
        Default: the ML-DSA public key.
    mldsa_public_key: optional ML-DSA public key bytes; if provided,
        must correspond to mldsa_secret_key and will be used for the
        co-key extension and ML-DSA signing (deterministic fixture).
    mldsa_secret_key: optional ML-DSA secret key bytes; if provided,
        must correspond to mldsa_public_key and will be used for
        ML-DSA signing; when omitted a fresh keypair is generated.
    serial_number: optional X.509 serial number; if omitted a random
        16-byte serial is generated.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    nb = not_before or (now - datetime.timedelta(days=1))
    na = not_after or (now + datetime.timedelta(days=365))

    if classical == "rsa":
        classical_key = rsa.generate_private_key(
            public_exponent=65537, key_size=rsa_key_size
        )
        spki_key = classical_key.public_key()
        sign_algorithm = hashes.SHA256()
    elif classical == "ec":
        classical_key = ec.generate_private_key(ec.SECP256R1())
        spki_key = classical_key.public_key()
        sign_algorithm = hashes.SHA256()
    else:
        raise ValueError(f"unsupported classical: {classical}")

    if mldsa_public_key is not None and mldsa_secret_key is not None:
        mldsa_pk = mldsa_public_key
        mldsa_sk = mldsa_secret_key
    else:
        mldsa_pk, mldsa_sk = generate_mldsa_keypair(mldsa_parameter_set)

    if serial_number is None:
        serial_number = int.from_bytes(__import__("os").urandom(16), "big") + 1

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or subject_cn)]
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(spki_key)
        .serial_number(serial_number)
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=False
        )
    )
    if include_composite_ext:
        payload = composite_ext_payload if composite_ext_payload is not None else mldsa_pk
        builder = builder.add_extension(
            UnrecognizedExtension(COMPOSITE_COKEY_OID, payload), critical=False
        )

    # Sign TBS with the classical key to obtain a well-formed base cert.
    if classical == "rsa":
        base_cert = builder.sign(classical_key, sign_algorithm)
        tbs = base_cert.tbs_certificate_bytes
        rsa_sig = classical_key.sign(tbs, padding.PKCS1v15(), hashes.SHA256())
    else:
        base_cert = builder.sign(classical_key, sign_algorithm)
        tbs = base_cert.tbs_certificate_bytes
        rsa_sig = b""

    mldsa_sig = sign_mldsa(tbs, mldsa_sk, mldsa_parameter_set)

    if composite_signature is None:
        composite_signature = rsa_sig + mldsa_sig

    cert_der = splice_composite_signature(
        base_cert.public_bytes(serialization.Encoding.DER), composite_signature
    )
    cert_pem = _der_to_pem(cert_der)
    return HybridFixture(
        cert_pem=cert_pem,
        rsa_key=classical_key,
        mldsa_parameter_set=mldsa_parameter_set,
        mldsa_public_key=mldsa_pk,
        mldsa_secret_key=mldsa_sk,
        not_before=nb,
        not_after=na,
    )


def flip_signature_byte(cert_pem: bytes, index: int, xor: int = 0x01) -> bytes:
    """Flip one byte inside the composite signature payload of a certificate.

    index is relative to the payload start (0 = first byte of the RSA half
    for rsa_sig || mldsa_sig layouts). Produces a new PEM certificate whose
    TBSCertificate is untouched; only signatureValue bytes change.
    """
    import base64

    body = b"".join(
        line for line in cert_pem.splitlines() if b"CERTIFICATE" not in line
    )
    der = base64.b64decode(body)
    tag, header, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a Certificate SEQUENCE")
    pos = header
    _, _, t1 = _read_tlv(der, pos)
    tbs = der[pos : pos + t1]
    pos += t1
    _, _, t2 = _read_tlv(der, pos)
    sig_alg = der[pos : pos + t2]
    pos += t2
    _, h3, t3 = _read_tlv(der, pos)
    bit_tlv = der[pos : pos + t3]
    payload = bit_tlv[h3 + 1 :]  # skip unused-bits byte
    payload = payload[:index] + bytes([payload[index] ^ xor]) + payload[index + 1 :]
    new_bit = _tlv(0x03, b"\x00" + payload)
    new_der = _tlv(0x30, tbs + sig_alg + new_bit)
    return _der_to_pem(new_der)


def _der_to_pem(der: bytes) -> bytes:
    import base64

    b64 = base64.encodebytes(der)
    body = b"".join(line for line in b64.splitlines(keepends=True))
    return b"-----BEGIN CERTIFICATE-----\n" + body + b"-----END CERTIFICATE-----\n"

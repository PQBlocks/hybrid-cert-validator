"""S10 slice tests: release readiness (spec §5 S10, §4 interop + cleanroom).

- test_openssl_classical_chain_agreement: OpenSSL 3.6.5 CLI cross-checks the
  product's classical-chain verdict on the fixture matrix (subprocess; OpenSSL is
  not a Python dependency). Both must agree on every fixture.
- test_cleanroom_install_import: clean-room check — build the wheel, install it
  into a fresh venv, import the package and run the console script.

Fixtures are generated on the fly by fixture_factory; the committed fixture
matrix (MANIFEST.json) provides the valid + corrupted structural cases.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from fixture_factory import build_hybrid_certificate

from pqblocks.hybrid_cert_validator import (
    CompositePolicy,
    HybridCertValidator,
    ValidationError,
)

LANE_ROOT = Path(__file__).resolve().parent.parent
COMMITTED_VALID = LANE_ROOT / "tests" / "fixtures" / "hybrid-valid-rsa3072-mldsa65.pem"
COMMITTED_CORRUPTED = LANE_ROOT / "tests" / "fixtures" / "hybrid-valid-corrupted.pem"


# ---------- DER helpers (reverse of fixture_factory.splice_composite_signature) ----------

def _read_tlv(data: bytes, pos: int):
    """Return (tag, header_len, total_len) of the TLV at pos."""
    tag = data[pos]
    length_byte = data[pos + 1]
    if length_byte < 0x80:
        length = length_byte
        header = 2
    else:
        n = length_byte & 0x7F
        length = int.from_bytes(data[pos + 2 : pos + 2 + n], "big")
        header = 2 + n
    return tag, header, header + length


def _tlv(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    length_bytes = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length_bytes)]) + length_bytes + content


def classical_only_der(cert_der: bytes, rsa_sig_len: int) -> bytes:
    """Rebuild the DER Certificate with only the classical RSA signature half.

    The composite fixture carries signatureValue = rsa_sig || mldsa_sig
    (fixed sizes under CNSA 2.0, fixture_factory splice format). Truncating the
    BIT STRING back to the RSA half yields a plain classical certificate that
    OpenSSL can parse and verify; TBS is byte-identical so the RSA signature
    over it stays valid.
    """
    tag, header, total = _read_tlv(cert_der, 0)
    assert tag == 0x30, "not a Certificate SEQUENCE"
    pos = header
    _, _, total1 = _read_tlv(cert_der, pos)
    tbs = cert_der[pos : pos + total1]
    pos += total1
    _, _, total2 = _read_tlv(cert_der, pos)
    sig_alg = cert_der[pos : pos + total2]
    pos += total2
    tag3, header3, total3 = _read_tlv(cert_der, pos)
    assert tag3 == 0x03, "signatureValue is not a BIT STRING"
    composite_sig = cert_der[pos + header3 + 1 : pos + total3]  # skip unused-bits 0x00
    return _tlv(0x30, tbs + sig_alg + _tlv(0x03, b"\x00" + composite_sig[:rsa_sig_len]))


def _pem(der: bytes) -> bytes:
    import base64

    b64 = base64.encodebytes(der).replace(b"\n", b"")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    body = b"\n".join(lines)
    return b"-----BEGIN CERTIFICATE-----\n" + body + b"\n-----END CERTIFICATE-----\n"


def product_classical_verdict(cert_pem: bytes) -> bool:
    """The product's classical-chain verdict for one fixture certificate."""
    v = HybridCertValidator(CompositePolicy.CNSA20_TRANSITION)
    try:
        return v.validate(cert_pem, trust_anchors=[cert_pem]).classical_valid
    except ValidationError:
        return False


def openssl_classical_verdict(cert_pem: bytes, workdir: Path) -> bool:
    """OpenSSL 3.6.5 verdict on the classical-only reconstruction of the cert.

    The composite signatureValue is not an OpenSSL-parseable signature, so the
    cross-check rebuilds the classical half (RSA sig only, TBS byte-identical)
    and verifies the self-signed classical chain.
    """
    cert = x509.load_pem_x509_certificate(cert_pem)
    rsa_sig_len = cert.public_key().key_size // 8
    classical_pem = _pem(classical_only_der(cert.public_bytes(Encoding.DER), rsa_sig_len))
    cert_file = workdir / "classical.pem"
    cert_file.write_bytes(classical_pem)
    # -check_ss_sig forces verification of the self-signed anchor's own
    # signature (default verify skips trust-anchor self-checks)
    proc = subprocess.run(
        ["openssl", "verify", "-CAfile", str(cert_file), "-check_ss_sig", str(cert_file)],
        capture_output=True, text=True, timeout=60,
    )
    return proc.returncode == 0


# ---------- interop: OpenSSL 3.6.5 agreement on every fixture ----------

def test_openssl_classical_chain_agreement(tmp_path):
    """Product and OpenSSL must agree on the classical-chain verdict for every fixture."""
    openssl = shutil.which("openssl")
    assert openssl, "OpenSSL CLI not present in factory env (INTEROP.md records n/a)"

    fixtures = {
        "committed-valid": COMMITTED_VALID.read_bytes(),
        "committed-corrupted": COMMITTED_CORRUPTED.read_bytes(),
    }
    for i in range(3):
        fixtures[f"generated-valid-{i}"] = build_hybrid_certificate().cert_pem

    disagreements = []
    for name, pem in fixtures.items():
        product = product_classical_verdict(pem)
        openssl_ok = openssl_classical_verdict(pem, tmp_path)
        print(f"  {name}: product_classical={product} openssl_classical={openssl_ok}")
        if product != openssl_ok:
            disagreements.append((name, product, openssl_ok))
    assert not disagreements, f"classical-chain verdict disagreement: {disagreements}"


# ---------- clean-room install ----------

def test_cleanroom_install_import():
    """Build the wheel, install into a fresh venv, import package + console script.

    Third-party dependencies (cryptography, pqc-wireformat, liboqs-python) are
    provided through the product env via a .pth file — the factory's documented
    release model (build system: "third-party deps come from the product env
    through a .pth"; wheels install --no-index --no-deps).
    """
    if not (LANE_ROOT / "pyproject.toml").exists():
        pytest.skip("Running inside isolated cleanroom environment where package is already installed")
    try:
        import build
    except ImportError:
        pytest.skip("build module not installed in current python environment")
    python = sys.executable
    import importlib.util

    factory_site = os.path.dirname(
        os.path.dirname(importlib.util.find_spec("cryptography").origin)
    )
    with tempfile.TemporaryDirectory(prefix="cleanroom-") as tmp:
        dist = Path(tmp) / "dist"
        venv = Path(tmp) / "venv"
        subprocess.run([python, "-m", "build", "--wheel", "--outdir", str(dist), str(LANE_ROOT)],
                       check=True, capture_output=True, text=True, timeout=600)
        wheels = list(dist.glob("*.whl"))
        assert len(wheels) == 1, f"expected exactly one wheel, got {wheels}"
        wheel = wheels[0]
        size_mb = wheel.stat().st_size / (1024 * 1024)
        print(f"  wheel: {wheel.name} {size_mb:.2f} MB")
        # kill metric (VALUE-CASE.md §4): binary wheel size ≤ 2 MB
        assert size_mb <= 2.0, f"wheel exceeds 2 MB kill metric: {size_mb:.2f} MB"

        subprocess.run([python, "-m", "venv", str(venv)], check=True, capture_output=True, timeout=300)
        venv_python = venv / "bin" / "python"
        subprocess.run([str(venv_python), "-m", "pip", "install", "--no-index", "--no-deps",
                        "--ignore-installed", str(wheel)],
                       check=True, capture_output=True, text=True, timeout=600)
        # documented release system dependency model: bridge third-party deps
        venv_site = (
            venv / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
        )
        assert venv_site.is_dir(), f"venv site-packages not found: {venv_site}"
        (venv_site / "factory_deps.pth").write_text(factory_site + "\n")

        probe = subprocess.run(
            [str(venv_python), "-c",
             "import pqblocks.hybrid_cert_validator as m; "
             "from pqblocks.hybrid_cert_validator import HybridCertValidator, CompositePolicy; "
             "from pqblocks.hybrid_cert_validator.cli import main; "
             "from pqblocks.hybrid_cert_validator.batch import validate_batch; "
             "print('import-ok', m.__version__)"],
            capture_output=True, text=True, timeout=120,
        )
        assert probe.returncode == 0, probe.stderr
        assert "import-ok" in probe.stdout

        # console script ships with the wheel (pyproject [project.scripts])
        script = venv / "bin" / "pqblocks-hybrid-cert-validate"
        assert script.is_file(), f"console script missing from wheel install: {script}"
        helpproc = subprocess.run([str(script), "--help"], capture_output=True, text=True, timeout=120)
        assert helpproc.returncode == 0, helpproc.stderr
        assert "--policy" in helpproc.stdout

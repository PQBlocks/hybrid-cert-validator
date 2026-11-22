"""S7 slice tests: CLI (spec §1.4).

Contract: argparse CLI with repeatable --trust-anchor, --output/--format/--fail-fast,
exit codes 0/1/2/3, single-JSON {"results": [...]} output. Every test drives the CLI
in a subprocess (sys.executable -m pqblocks.hybrid_cert_validator.cli) exactly as a
CI/CD pipeline would. Fixtures are generated on the fly by fixture_factory (S4
tooling); the committed corrupted fixture provides the malformed-PEM case.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from fixture_factory import build_hybrid_certificate, flip_signature_byte

LANE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(*cli_args, expect_success=False):
    env = dict(os.environ)
    env.setdefault("PYTHONWARNINGS", "ignore")
    src = os.path.join(LANE_ROOT, "src")
    if os.path.isdir(src) and src not in env.get("PYTHONPATH", ""):
        env["PYTHONPATH"] = f"{src}:{env.get('PYTHONPATH', '')}".strip(":")
    proc = subprocess.run(
        [sys.executable, "-m", "pqblocks.hybrid_cert_validator.cli", *cli_args],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    return proc


@pytest.fixture()
def valid_cert_and_anchor(tmp_path):
    """A valid self-anchored hybrid fixture written to disk (S4 factory)."""
    fix = build_hybrid_certificate()
    cert = tmp_path / "cert-valid.pem"
    anchor = tmp_path / "anchor.pem"
    cert.write_bytes(fix.cert_pem)
    anchor.write_bytes(fix.cert_pem)
    return cert, anchor


@pytest.fixture()
def failing_cert(tmp_path):
    """A valid-structure certificate whose composite signature bit was flipped."""
    fix = build_hybrid_certificate()
    bad = flip_signature_byte(fix.cert_pem, 384 + 3309 - 1)
    p = tmp_path / "cert-tampered.pem"
    p.write_bytes(bad)
    return p


# ---------- exit code 0: all valid ----------

def test_cli_exit0_valid_cert_stdout_json(valid_cert_and_anchor):
    cert, anchor = valid_cert_and_anchor
    proc = run_cli("--policy", "CNSA20_TRANSITION", "--trust-anchor", str(anchor), str(cert))
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert set(payload) == {"results"}
    assert len(payload["results"]) == 1
    assert payload["results"][0]["composite"]["valid"] is True


def test_cli_output_file_vs_stdout(valid_cert_and_anchor, tmp_path):
    cert, anchor = valid_cert_and_anchor
    out = tmp_path / "evidence.json"
    proc = run_cli(
        "--policy", "CNSA20_TRANSITION", "--trust-anchor", str(anchor),
        "--output", str(out), str(cert),
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(out.read_text())
    assert set(payload) == {"results"}
    # the JSON went to the file, not to stdout
    assert '"results"' not in proc.stdout


# ---------- exit code 1: at least one certificate failed ----------

def test_cli_exit1_failing_cert(failing_cert, valid_cert_and_anchor):
    cert, anchor = valid_cert_and_anchor
    proc = run_cli(
        "--policy", "CNSA20_TRANSITION", "--trust-anchor", str(anchor),
        str(failing_cert),
    )
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["results"][0]["composite"]["valid"] is False
    assert payload["results"][0]["composite"]["error"]
    assert "VerificationError" in proc.stderr


def test_cli_exit1_when_any_cert_fails(valid_cert_and_anchor, failing_cert):
    cert, anchor = valid_cert_and_anchor
    proc = run_cli(
        "--policy", "CNSA20_TRANSITION", "--trust-anchor", str(anchor),
        str(cert), str(failing_cert),
    )
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert len(payload["results"]) == 2


# ---------- exit code 2: usage errors ----------

def test_cli_exit2_nonexistent_input_file(valid_cert_and_anchor):
    _, anchor = valid_cert_and_anchor
    proc = run_cli(
        "--policy", "CNSA20_TRANSITION", "--trust-anchor", str(anchor),
        "/nonexistent/path/cert.pem",
    )
    assert proc.returncode == 2


def test_cli_exit2_bad_policy_value(valid_cert_and_anchor):
    cert, anchor = valid_cert_and_anchor
    proc = run_cli("--policy", "NOT_A_POLICY", "--trust-anchor", str(anchor), str(cert))
    assert proc.returncode == 2


def test_cli_exit2_missing_policy(valid_cert_and_anchor):
    cert, anchor = valid_cert_and_anchor
    proc = run_cli("--trust-anchor", str(anchor), str(cert))
    assert proc.returncode == 2


def test_cli_exit2_nonexistent_trust_anchor(valid_cert_and_anchor):
    cert, _ = valid_cert_and_anchor
    proc = run_cli("--policy", "CNSA20_TRANSITION", "--trust-anchor", "/nonexistent/anchor.pem", str(cert))
    assert proc.returncode == 2


def test_cli_exit2_no_certs(valid_cert_and_anchor):
    _, anchor = valid_cert_and_anchor
    proc = run_cli("--policy", "CNSA20_TRANSITION", "--trust-anchor", str(anchor))
    assert proc.returncode == 2


# ---------- exit code 3: internal errors ----------

def test_cli_exit3_trust_anchor_parse_failure(valid_cert_and_anchor, tmp_path):
    cert, _ = valid_cert_and_anchor
    bad_anchor = tmp_path / "garbage-anchor.pem"
    bad_anchor.write_bytes(b"this is not a PEM certificate at all")
    proc = run_cli(
        "--policy", "CNSA20_TRANSITION", "--trust-anchor", str(bad_anchor),
        str(cert),
    )
    assert proc.returncode == 3


# ---------- flags ----------

def test_cli_format_text(valid_cert_and_anchor):
    cert, anchor = valid_cert_and_anchor
    proc = run_cli(
        "--policy", "CNSA20_TRANSITION", "--trust-anchor", str(anchor),
        "--format", "text", str(cert),
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip()


def test_cli_fail_fast_short_circuits(valid_cert_and_anchor, failing_cert):
    """--fail-fast: stop at the first failing certificate; later certs unprocessed."""
    cert, anchor = valid_cert_and_anchor
    proc = run_cli(
        "--policy", "CNSA20_TRANSITION", "--trust-anchor", str(anchor),
        "--fail-fast", str(failing_cert), str(cert),
    )
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert len(payload["results"]) == 1, "fail-fast must not process certs after the first failure"


def test_cli_repeatable_trust_anchor(valid_cert_and_anchor, tmp_path):
    """--trust-anchor may be repeated; each adds anchors."""
    cert, anchor = valid_cert_and_anchor
    other = tmp_path / "anchor2.pem"
    other.write_bytes(anchor.read_bytes())
    proc = run_cli(
        "--policy", "CNSA20_TRANSITION",
        "--trust-anchor", str(anchor),
        "--trust-anchor", str(other),
        str(cert),
    )
    assert proc.returncode == 0, proc.stderr


def test_cli_trust_anchor_omitted_uses_system_store(valid_cert_and_anchor):
    """Omitted --trust-anchor = system trust store: must not be a usage error."""
    cert, _ = valid_cert_and_anchor
    proc = run_cli("--policy", "CNSA20_TRANSITION", str(cert))
    # fixture anchor is not a system CA: untrusted chain → exit 1, never a crash (3)
    assert proc.returncode == 1, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["results"][0]["composite"]["valid"] is False

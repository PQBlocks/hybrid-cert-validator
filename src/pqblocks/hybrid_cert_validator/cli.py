"""CLI entry point for the hybrid certificate validator (spec §1.4).

Exit codes:
    0 — every certificate validated (composite_valid=True for all)
    1 — at least one certificate failed validation (composite_valid=False)
    2 — usage error: unknown argument, non-existent file, bad policy value,
        unreadable input
    3 — internal error: trust-anchor parse failure, unexpected exception

Output: one JSON object {"results": [<evidence_bundle>, ...]} to --output or
stdout (--format json), or a per-certificate text summary on stdout
(--format text). Calls only the public API in spec §1.1.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from typing import List, Optional

from cryptography import x509

from pqblocks.hybrid_cert_validator import (
    CompositePolicy,
    HybridCertValidator,
    InvalidPEM,
    PolicyViolation,
    ValidationError,
    VerificationError,
)

_PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL
)


def _split_pem_certs(data: bytes) -> List[bytes]:
    """Extract PEM CERTIFICATE blocks; raise InvalidPEM when there are none."""
    blocks = _PEM_CERT_RE.findall(data)
    if not blocks:
        raise InvalidPEM("PEM parse failed: no CERTIFICATE block found")
    return [block + b"\n" for block in blocks]


def _load_anchor_pem(path: str) -> List[bytes]:
    """Read a trust-anchor file, parse every CERTIFICATE block, return raw PEMs.

    Raises:
        OSError: file unreadable/non-existent (caller maps to exit 2).
        InvalidPEM: no parseable certificate (caller maps to exit 3).
    """
    with open(path, "rb") as handle:
        data = handle.read()
    anchors: List[bytes] = []
    for block in _split_pem_certs(data):
        # fail-fast parse check: an anchor that pyca cannot parse is an
        # internal error (exit 3), never silently passed to the validator
        x509.load_pem_x509_certificate(block)
        anchors.append(block)
    if not anchors:
        raise InvalidPEM(f"trust anchor {path}: no parseable certificate")
    return anchors


def _failed_bundle(policy: CompositePolicy, reason: str) -> dict:
    from .result import failed_bundle

    return failed_bundle(policy, reason)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqblocks-hybrid-cert-validate",
        description="Hybrid X.509 certificate validator for classical + PQC signature chains.",
    )
    parser.add_argument(
        "certs",
        nargs="+",
        metavar="cert",
        help="PEM certificate(s) to validate (1..N).",
    )
    parser.add_argument(
        "--policy",
        type=str.upper,
        required=True,
        choices=[p.name for p in CompositePolicy],
        help="Regulatory policy profile to enforce (e.g. CNSA20_TRANSITION).",
    )
    parser.add_argument(
        "--trust-anchor",
        action="append",
        default=None,
        metavar="PATH",
        help="Trust-anchor PEM file; may be repeated; omitted = system trust store.",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        default=None,
        help="Output path for the evidence-bundle JSON; omitted = stdout.",
    )
    parser.add_argument(
        "--format",
        choices=["json", "text"],
        default="json",
        help="Output format (default json).",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Exit on the first failing certificate instead of validating all.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        # ---------- trust anchors ----------
        try:
            anchors: Optional[List[bytes]] = None
            if args.trust_anchor is not None:
                anchors = []
                for path in args.trust_anchor:
                    anchors.extend(_load_anchor_pem(path))
        except OSError as exc:
            print(f"usage error: cannot read trust anchor: {exc}", file=sys.stderr)
            sys.exit(2)
        except (InvalidPEM, ValueError) as exc:
            print(f"internal error: trust-anchor parse failure: {exc}", file=sys.stderr)
            sys.exit(3)

        policy = CompositePolicy[args.policy]
        validator = HybridCertValidator(policy=policy)

        # ---------- per-certificate validation ----------
        results: List[dict] = []
        all_valid = True
        for cert_path in args.certs:
            try:
                with open(cert_path, "rb") as handle:
                    cert_pem = handle.read()
            except OSError as exc:
                print(f"usage error: cannot read certificate: {exc}", file=sys.stderr)
                sys.exit(2)
            try:
                result = validator.validate(cert_pem, trust_anchors=anchors)
                bundle = result.evidence_bundle()
                ok = result.composite_valid
            except (ValidationError, TypeError) as exc:
                # a certificate that fails to validate is a failed certificate
                # (exit 1), not a CLI crash; the typed reason goes to stderr
                # (human log) while the evidence bundle stays §1.3-schema pure
                print(
                    f"error: {cert_path}: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
                bundle = _failed_bundle(policy, f"{type(exc).__name__}: {exc}")
                ok = False
            results.append(bundle)
            if not ok:
                all_valid = False
                if args.fail_fast:
                    break

        # ---------- output ----------
        if args.format == "json":
            payload = json.dumps({"results": results}, indent=2)
            if args.output is not None:
                with open(args.output, "w") as handle:
                    handle.write(payload + "\n")
            else:
                print(payload)
        else:
            for path, bundle in zip(args.certs[: len(results)], results):
                composite = bundle["composite"]
                print(
                    f"{path}: composite_valid={composite['valid']}"
                    + (f" error={composite['error']}" if not composite["valid"] else "")
                )

        sys.exit(0 if all_valid else 1)

    except (PolicyViolation, VerificationError, InvalidPEM) as exc:
        # raised outside the per-cert loop (configuration/anchor setup): not a
        # per-certificate verdict, so it cannot be exit 1
        print(f"internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(3)
    except Exception as exc:  # unexpected exception → exit 3 (§1.4)
        print(f"internal error: unexpected exception: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(3)


if __name__ == "__main__":
    main()

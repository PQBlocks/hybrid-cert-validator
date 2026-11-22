"""Batch validation: stream certificates from a directory (spec §5 slice S9).

Streaming design (CI/CD workload, spec §6 sizes 100 / 1,000 / 10,000 / 100,000):
results are yielded one at a time — the batch never materialises all evidence
bundles in memory. A certificate that fails validation yields a failed bundle
(§1.5 exception mapping, same semantics as the CLI per-cert path); the stream
never raises mid-way on per-certificate failures.

Output lines carry the file path next to the evidence bundle because §1.3
forbids paths *inside* a bundle; the batch envelope is not a bundle.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator, List, Optional, Tuple, Union

from .errors import ValidationError
from .policy import CompositePolicy
from .result import ValidationResult
from .validator import HybridCertValidator

PathLike = Union[str, Path]


def iter_cert_paths(directory: PathLike) -> Iterator[Path]:
    """Yield certificate files (*.pem, case-insensitive) in sorted order."""
    root = Path(directory)
    if not root.exists():
        raise FileNotFoundError(f"directory not found: {directory}")
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {directory}")
    for path in sorted(root.iterdir()):
        if path.is_file() and path.suffix.lower() == ".pem":
            yield path


def _failed_bundle(policy: CompositePolicy, reason: str) -> dict:
    from .result import failed_bundle

    return failed_bundle(policy, reason)


def validate_batch(
    directory: PathLike,
    *,
    policy: CompositePolicy = CompositePolicy.CNSA20_TRANSITION,
    trust_anchors: Optional[List[bytes]] = None,
) -> Iterator[Tuple[str, dict]]:
    """Stream (file_name, evidence_bundle) pairs for every *.pem in directory.

    Per-certificate validation failures (any ValidationError or TypeError from
    §1.5) yield a failed bundle — they never abort the stream. I/O errors on a
    certificate file are surfaced as failed bundles too (the file's contents
    cannot be validated; that is a failed certificate, not a batch crash).
    """
    validator = HybridCertValidator(policy=policy)
    for path in iter_cert_paths(directory):
        try:
            cert_pem = path.read_bytes()
        except OSError as exc:
            yield path.name, _failed_bundle(policy, f"OSError: {exc}")
            continue
        try:
            result: ValidationResult = validator.validate(cert_pem, trust_anchors=trust_anchors)
            yield path.name, result.evidence_bundle()
        except (ValidationError, TypeError) as exc:
            yield path.name, _failed_bundle(policy, f"{type(exc).__name__}: {exc}")


def write_batch_jsonl(
    directory: PathLike,
    output_path: PathLike,
    *,
    policy: CompositePolicy = CompositePolicy.CNSA20_TRANSITION,
    trust_anchors: Optional[List[bytes]] = None,
) -> int:
    """Write one JSON line per certificate to output_path; returns the count."""
    count = 0
    with open(output_path, "w") as handle:
        for name, bundle in validate_batch(
            directory, policy=policy, trust_anchors=trust_anchors
        ):
            handle.write(json.dumps({"path": name, "evidence": bundle}) + "\n")
            count += 1
    return count

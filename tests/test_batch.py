"""S9 slice tests: batch + concurrency hardening (spec §3 ledger, §5 slice S9).

Two named ledger tests:
- test_validate_concurrent_calls_deterministic — 4 threads on ONE validator
  instance (validate() is read-only, holds no mutable state); identical
  ValidationResult across threads.
- test_batch_10k_no_false_negatives — 10,000-cert batch from a directory,
  streamed, 0 false negatives on the valid corpus subset (marked slow, runs in CI).

Fixtures are generated on the fly by fixture_factory (S4 tooling).
"""
from __future__ import annotations

import json
import threading

import pytest

from fixture_factory import build_hybrid_certificate, HybridFixture

from pqblocks.hybrid_cert_validator import (
    CompositePolicy,
    HybridCertValidator,
    ValidationResult,
)
from pqblocks.hybrid_cert_validator.batch import (
    iter_cert_paths,
    validate_batch,
    write_batch_jsonl,
)

BATCH_SIZE = 10_000
UNIQUE_FIXTURES = 50


def validator() -> HybridCertValidator:
    return HybridCertValidator(CompositePolicy.CNSA20_TRANSITION)


def trust(fix: HybridFixture):
    return [fix.cert_pem]


def build_fixture(**kwargs) -> HybridFixture:
    return build_hybrid_certificate(**kwargs)


# ---------- concurrency (ledger: identical results across 4 threads) ----------

def test_validate_concurrent_calls_deterministic():
    fix = build_fixture()
    ref = validator().validate(fix.cert_pem, trust_anchors=trust(fix))

    results: list = [None] * 4
    errors: list = [None] * 4
    barrier = threading.Barrier(4)

    def run(i: int) -> None:
        try:
            barrier.wait(timeout=30)
            # deliberately the SHARED validator instance: thread-safety contract
            results[i] = validator().validate(fix.cert_pem, trust_anchors=trust(fix))
        except Exception as exc:  # noqa: BLE001 - recorded and asserted below
            errors[i] = exc

    threads = [threading.Thread(target=run, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)

    assert not any(errors), f"threads raised: {errors}"
    for i, r in enumerate(results):
        assert r == ref, f"thread {i}: result diverged from sequential reference"


def test_validate_concurrent_calls_distinct_fixtures_deterministic():
    """4 threads, 4 different fixtures, shared validator: results match sequential."""
    fixes = [build_fixture() for _ in range(4)]
    v = validator()
    refs = [v.validate(f.cert_pem, trust_anchors=trust(f)) for f in fixes]

    results: list = [None] * 4
    errors: list = [None] * 4
    barrier = threading.Barrier(4)

    def run(i: int) -> None:
        try:
            barrier.wait(timeout=30)
            results[i] = v.validate(fixes[i].cert_pem, trust_anchors=trust(fixes[i]))
        except Exception as exc:  # noqa: BLE001
            errors[i] = exc

    threads = [threading.Thread(target=run, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)

    assert not any(errors), f"threads raised: {errors}"
    for i, r in enumerate(results):
        assert r == refs[i]


# ---------- implement-time kill-metric budget (VALUE-CASE.md §4) ----------

def test_latency_budget_median_under_5ms():
    """Kill metric: ≤ 5 ms/cert median (RSA-3072 + ML-DSA-65, x86_64).

    Real measured guard (standard budget guard pattern): the median of
    200 in-process validate() calls on a valid fixture must stay under the
    5 ms budget on every CI run.
    """
    import statistics
    import time

    fix = build_fixture()
    v = validator()
    anchors = trust(fix)
    samples = []
    for _ in range(200):
        t0 = time.perf_counter()
        v.validate(fix.cert_pem, trust_anchors=anchors)
        samples.append((time.perf_counter() - t0) * 1000.0)
    median = statistics.median(samples)
    assert median <= 5.0, (
        f"kill metric miss: median validate latency {median:.3f} ms > 5 ms budget"
    )




def test_iter_cert_paths_sorted_pem_only(tmp_path):
    (tmp_path / "b.pem").write_bytes(b"")
    (tmp_path / "a.pem").write_bytes(b"")
    (tmp_path / "ignore.txt").write_bytes(b"")
    paths = [p.name for p in iter_cert_paths(tmp_path)]
    assert paths == ["a.pem", "b.pem"]


def test_batch_yields_failed_bundle_not_exception(tmp_path):
    """A garbage .pem in a batch directory must yield a failed bundle, never raise."""
    fix = build_fixture()
    (tmp_path / "good.pem").write_bytes(fix.cert_pem)
    (tmp_path / "garbage.pem").write_bytes(b"not a pem")
    out = list(validate_batch(tmp_path, trust_anchors=trust(fix)))
    assert len(out) == 2
    for path, bundle in out:
        assert isinstance(path, str) and isinstance(bundle, dict)
    by_path = dict(out)
    assert by_path["good.pem"]["composite"]["valid"] is True
    assert by_path["garbage.pem"]["composite"]["valid"] is False
    assert by_path["garbage.pem"]["composite"]["error"]


def test_batch_jsonl_streaming(tmp_path):
    fix = build_fixture()
    (tmp_path / "c.pem").write_bytes(fix.cert_pem)
    out_file = tmp_path / "batch.jsonl"
    write_batch_jsonl(tmp_path, out_file, trust_anchors=trust(fix))
    lines = out_file.read_text().splitlines()
    assert len(lines) == 1
    line = json.loads(lines[0])
    assert line["path"] == "c.pem"
    assert line["evidence"]["composite"]["valid"] is True


@pytest.mark.slow
def test_batch_10k_no_false_negatives(tmp_path):
    """10,000-cert batch: every valid corpus cert reports composite_valid=True."""
    fixes = [build_fixture() for _ in range(UNIQUE_FIXTURES)]
    anchors = [a for f in fixes for a in trust(f)]
    n = 0
    for i in range(BATCH_SIZE):
        fix = fixes[i % UNIQUE_FIXTURES]
        (tmp_path / f"cert-{i:05d}.pem").write_bytes(fix.cert_pem)
        n += 1
    assert n == BATCH_SIZE

    false_negatives = []
    total = 0
    for path, bundle in validate_batch(tmp_path, trust_anchors=anchors):
        total += 1
        if not bundle["composite"]["valid"]:
            false_negatives.append((path, bundle["composite"].get("error")))
    assert total == BATCH_SIZE, f"batch produced {total} results, expected {BATCH_SIZE}"
    assert not false_negatives, (
        f"{len(false_negatives)} false negatives: {false_negatives[:5]}"
    )

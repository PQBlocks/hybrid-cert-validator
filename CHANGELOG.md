# Changelog - pqblocks-hybrid-cert-validator

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1]

### Fixed
- Install and import the published `pqblocks-wire` dependency.

### Changed
- Require Python 3.11 or later, matching the wire-format dependency.

## [0.1.0] - 2026-11-22

### Added
- Initial public release of `pqblocks-hybrid-cert-validator`.
- Dual-signature verification for composite X.509 certificates combining RSA-3072 and ML-DSA-65.
- CNSA 2.0 transition and strict policy engine support (`CNSA20_TRANSITION`, `CNSA20_STRICT`).
- High-throughput batch streaming API (`validate_batch`, `write_batch_jsonl`) processing >10,000 certificates with zero false negatives.
- Command-line interface (`pqblocks-hybrid-cert-validate`).
- Thread-safe, stateless validator engine meeting strict <5ms median latency budget.

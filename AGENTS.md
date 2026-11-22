# Agent Integration Guidelines — pqblocks-hybrid-cert-validator

Operational principles for automated agents interacting with `pqblocks-hybrid-cert-validator`.

---

## Operational Guidelines

- The validator is stateless and thread-safe. Agents may reuse a single instance across concurrent workers.
- CLI outputs can be formatted as JSON lines via `--output jsonl` for automated parsing.
- Certificates failing validation return `ValidationResult(is_valid=False)` with descriptive error codes rather than unhandled crashes.

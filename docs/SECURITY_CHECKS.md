# Security checks

## Dependency audit (run before each release)

    pip install -r requirements-dev.txt
    pip-audit -r requirements.txt

A clean run prints "No known vulnerabilities found". If it lists packages,
record them below, then upgrade only the affected package and rerun the tests.

| Date       | Result                      | Action taken |
|------------|-----------------------------|--------------|
| 2026-12-13 | No known vulnerabilities found | None needed |

## Automated checks

- `tests/test_security_controls.py`: every protected route refuses requests
  without a valid key, the security headers are present, keys never reach the
  logs, and no application code uses `eval` or `exec`.
- `tests/test_malformed_inputs.py`: malformed, hostile and truncated reports
  get a clean 4xx answer, never a traceback or a 500.
- `tests/test_api.py`, `tests/test_rate_limit.py`, `tests/test_keys.py`:
  authentication, scope, size limits, rate limits and key rotation.

## Known limits (accepted for now)

- Rate-limit counts live in memory and reset when the server restarts.
- Keys have no expiry yet; rotation and revocation are manual.
- The HTTPS certificate is self-signed and for local use only.
- One server process with one SQLite connection; this is not built for load.

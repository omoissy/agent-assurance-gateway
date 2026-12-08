# Security Policy

## Reporting a Vulnerability
Please open a GitHub Security Advisory on this repository rather than filing a public issue.

## Scope & Data Hygiene
- The repository contains no datasets. The only sample inputs are the short synthetic strings in `src/aag/demo.py` and `tests/`.
- No credentials, API keys, proprietary employer code, or confidential customer records are committed to this repository. `.env` files are gitignored.
- The test signing key in `tests/test_mcp_proxy_e2e.py` is a fixed, test-only string. The proxy has no built-in key: it reads `AAG_AUDIT_HMAC_KEY` from the environment, refuses to start without it unless `--dev-unsigned` is passed, and does not pass it to the upstream server. Treat that key as a secret, since anyone holding it can forge audit records.
- CI runs `ruff`, `pytest`, the offline demo, and `pip-audit` on every push to `main` and every pull request, and fails if `pip-audit` reports a known vulnerability. A separate workflow runs `gitleaks` over the full history on every push and pull request.

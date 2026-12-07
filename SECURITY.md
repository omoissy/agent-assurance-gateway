# Security Policy

## Reporting a Vulnerability
Please open a GitHub Security Advisory on this repository rather than filing a public issue.

## Scope & Data Hygiene
- All committed datasets under `data/sample/` are synthetic or derived from public records.
- No credentials, API keys, proprietary employer code, or confidential customer records are committed to this repository.
- CI runs `ruff`, `pytest`, and `pip-audit` on every push and pull request.

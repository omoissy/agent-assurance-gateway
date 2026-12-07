# Agent Assurance Gateway

Security gateway, MCP tool/response scanner, hash-chained audit log, and deterministic evaluation harness for AI agents. Calls standalone [`omoissy/cve-exploit-forecast`](https://github.com/omoissy/cve-exploit-forecast) as an upstream scoring service so existing CV links stay intact.

## What Is Built (Phase 1–2 MVP)
- **MCP Tool & Response Scanner (`src/aag/scanner.py`):** Detects prompt injections hidden in CLI error outputs and split-payload exfiltration across sequential tool calls (`GhostSplice` pattern).
- **Deny-by-Default Policy & Hash-Chained Audit Log (`src/aag/policy.py`):** Restricts tool execution to explicit allowlists and verifies tamper-evident SHA-256 log chains.
- **Deterministic Eval Harness & NIST AI RMF Card (`src/aag/eval_harness.py`):** Enforces number-faithfulness checks against upstream model outputs and emits an automated NIST AI RMF summary.

## Reproduce
```bash
make install
make test
make demo
```

## Planned Next Phases
- Live MCP proxy server wrapping `GridQueue` and `AssetPulse Ops`
- Inference latency & token-cost benchmark suite + Kubernetes serving manifests

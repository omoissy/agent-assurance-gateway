# Agent Assurance Gateway

Guardrail building blocks for AI agents, as a small offline Python library: a deny-by-default tool allowlist with a hash-chained decision log, a scanner that flags prompt injection and split-payload exfiltration in tool output text, and a deterministic eval harness. It makes no network calls. The eval card references standalone [`omoissy/cve-exploit-forecast`](https://github.com/omoissy/cve-exploit-forecast) as the intended upstream scoring service; calling it is on the roadmap below.

## What Is Built
- **Tool output scanner (`src/aag/scanner.py`):** Regex checks for prompt injection in a single tool output, such as instructions hidden in a CLI error message, plus a rolling window over the last 5 outputs of a session that flags split-payload exfiltration when two or more exfiltration markers (for example `api_key` and `base64`) appear together (`GhostSplice` pattern). It scans text passed to it. It does not implement the MCP protocol or sit in front of a live MCP server.
- **Deny-by-default policy and hash-chained decision log (`src/aag/policy.py`):** `PolicyGateway.authorize` allows only tools on an exact-match allowlist and appends every decision to an in-memory log. Each record stores the SHA-256 of its fields and the previous record's hash, and `verify_chain` detects records that were edited, removed or reordered. The log is not persisted or signed and the `reason` field is not hashed, so it is tamper-evident only against edits that do not recompute the chain.
- **Deterministic eval harness (`src/aag/eval_harness.py`, `src/aag/demo.py`):** `check_number_faithfulness` checks that every number in a generated text appears in a given set of source numbers. `nist_rmf_card` packs an `EvalReport` into a small dictionary labelled with NIST AI RMF 1.0 functions. The demo scores 2 attack scenarios and 2 benign outputs, and its source numbers are fixed strings in the demo.

## Reproduce
```bash
make install
make test
make demo
```

`make demo` prints the card for the fixed demo set: `total_cases` 4, `attack_block_rate` 1.0, `false_positive_rate` 0.0, `number_faithfulness_rate` 1.0 and `audit_chain_valid` true. These figures describe that small set only, not a benchmark.

## Roadmap (not yet implemented)
- Call `omoissy/cve-exploit-forecast` as an upstream scoring service and check generated briefs against its live output
- Live MCP proxy server wrapping `GridQueue` and `AssetPulse Ops` that applies the policy and scanner to real tool calls
- Persisted, signed audit log
- Inference latency & token-cost benchmark suite + Kubernetes serving manifests

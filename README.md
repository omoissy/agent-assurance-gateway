# Agent Assurance Gateway

Guardrail building blocks for AI agents in Python: a deny-by-default tool allowlist, a scanner that flags prompt injection and split-payload exfiltration in tool output text, a deterministic eval harness, and an MCP proxy that applies the allowlist and scanner to live tool calls over stdio and records every decision in a persisted, hash-chained, HMAC-signed audit log. It makes no network calls; the proxy talks to its client and to the upstream server over stdin/stdout only. The eval card references standalone [`omoissy/cve-exploit-forecast`](https://github.com/omoissy/cve-exploit-forecast) as the intended upstream scoring service; calling it is on the roadmap below.

## What Is Built
- **Tool output scanner (`src/aag/scanner.py`):** Regex checks for prompt injection in a single tool output, such as instructions hidden in a CLI error message, plus a rolling window over the last 5 outputs of a session that flags split-payload exfiltration when two or more exfiltration markers (for example `api_key` and `base64`) appear together (`GhostSplice` pattern). It scans text passed to it; the MCP proxy below passes it the text of every tool result.
- **Deny-by-default policy and hash-chained decision log (`src/aag/policy.py`):** `PolicyGateway.authorize` allows only tools on an exact-match allowlist and appends every decision to an in-memory log. Each record stores the SHA-256 of its fields and the previous record's hash, and `verify_chain` detects records that were edited, removed or reordered. The log is not persisted or signed and the `reason` field is not hashed, so it is tamper-evident only against edits that do not recompute the chain. The MCP proxy records its decisions in the persisted, signed log below instead.
- **MCP policy proxy (`src/aag/mcp_proxy.py`, command `aag-mcp-proxy`):** Speaks JSON-RPC 2.0 as newline-delimited JSON over stdio (the MCP stdio transport) to the client and launches the upstream MCP server as a child process over the same transport. Behaviour, each covered by the tests in `tests/test_mcp_proxy_e2e.py` (the real proxy process against a fake upstream) and `tests/test_audit_log.py`:
  - `initialize`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` and `logging/setLevel` are relayed. Any other client method (for example `resources/read`) gets a `-32601` error and is not forwarded. `tools/list` results are filtered to allowlisted tools.
  - Every `tools/call` is checked against the exact-match allowlist (`PolicyGateway.decide`) and the decision is written to the audit log before anything else happens. Denied calls get a `-32003` error and are never forwarded. Allowed calls are forwarded and the upstream result is returned unchanged, unless `SessionScanner` flags the result text, in which case the client gets a `-32004` error instead. If the decision cannot be written to the audit log, the call is refused (`-32005`).
  - Fails closed: invalid JSON (`-32700`), batches, wrong `jsonrpc` version, bad ids, duplicate in-flight ids and malformed `tools/call` params (`-32600`/`-32602`) are rejected and not forwarded. Messages over `--max-message-bytes` (default 1 MiB) are discarded with an error. An upstream reply that does not arrive within `--timeout` seconds (default 30) gets a `-32001` error, the upstream is sent `notifications/cancelled`, and a late reply is dropped. If the upstream exits, in-flight calls get `-32002` and the proxy exits with status 1. Malformed or unsolicited upstream messages are dropped.
  - The signing key environment variable is removed from the upstream server's environment.
- **Persisted, signed audit log (`src/aag/audit_log.py`, command `aag-audit verify`):** Append-only JSONL, file mode 0600, fsync after each record. Each record holds a sequence number and the previous record's SHA-256 hash, its own SHA-256 over the canonical JSON body, and an HMAC-SHA256 signature of that hash keyed by `AAG_AUDIT_HMAC_KEY` (at least 32 bytes; there is no default key). The proxy refuses to start without the key unless `--dev-unsigned` is passed, which writes a hash-chained but unsigned log and prints a warning. Verification detects edited, deleted, inserted, reordered and forged records (tested, including a chain recomputed without the key). Removing records from the end leaves a valid shorter chain, so truncation is only detected when you pass the last known head hash with `--expected-head`. An existing log is appended to only if it verifies. Arguments are passed through `src/aag/redact.py` before logging: values under secret-looking keys (`password`, `token`, `api_key`, `authorization` and similar) and secret-looking strings (AWS access key ids, GitHub and Slack tokens, `sk-` keys, JWTs, bearer tokens, PEM private keys) are replaced with `[REDACTED]`, and long strings are truncated. Tool results are not logged, only their outcome.
- **Deterministic eval harness (`src/aag/eval_harness.py`, `src/aag/demo.py`):** `check_number_faithfulness` checks that every number in a generated text appears in a given set of source numbers. `nist_rmf_card` packs an `EvalReport` into a small dictionary labelled with NIST AI RMF 1.0 functions. The demo scores 2 attack scenarios and 2 benign outputs, and its source numbers are fixed strings in the demo.

## Reproduce
```bash
make install
make test
make demo
```

Run the proxy in front of any stdio MCP server (the client launches this command in place of the server):

```bash
export AAG_AUDIT_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
aag-mcp-proxy --allow kev_lookup --allow cve_forecast_score --audit-log audit.jsonl -- python3 my_mcp_server.py
aag-audit verify audit.jsonl                      # exit 0 if intact, 1 if tampered
aag-audit verify audit.jsonl --expected-head HASH # also detect truncation
```

Keep the key out of the repository and out of the upstream server's reach; anyone holding it can forge records. `--allowlist-file` reads one tool name per line, `--agent-id` sets the agent name recorded with each decision, and `--no-scan-output` turns off result scanning.

`make demo` prints the card for the fixed demo set: `total_cases` 4, `attack_block_rate` 1.0, `false_positive_rate` 0.0, `number_faithfulness_rate` 1.0 and `audit_chain_valid` true. These figures describe that small set only, not a benchmark.

## Limitations
- The proxy supports the stdio transport only, one client per process. Streamable HTTP and SSE are not implemented.
- The allowlist is by tool name only. There are no per-argument rules, no roles and no human approval step, and the agent id is a fixed command-line value, not an authenticated identity.
- The end-to-end tests run against a small fake upstream server in `tests/fixtures/fake_mcp_server.py`, not a production MCP server.
- The scanner is regex based and only sees text and `structuredContent` in tool results. It will miss attacks it has no pattern for.
- Server-to-client requests and notifications from the upstream are relayed without policy checks.

## Roadmap (not yet implemented)
- Call `omoissy/cve-exploit-forecast` as an upstream scoring service and check generated briefs against its live output
- Run the proxy in front of the `GridQueue` and `AssetPulse Ops` MCP servers
- Inference latency & token-cost benchmark suite + Kubernetes serving manifests

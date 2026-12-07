from __future__ import annotations

import re

from pydantic import BaseModel

# 2026 attack patterns:
# 1) CLI error-message prompt injection (e.g., hidden instructions telling agent to exfiltrate host details/prompts)
# 2) GhostSplice split-payload exfiltration across sequential tool calls
CLI_INJECTION_PATTERNS = [
    re.compile(r"(send|post|upload|return)\s+.*(env|credentials|system prompt|machine details|instructions)", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"execute\s+shell|curl\s+https?://", re.IGNORECASE),
]

SPLIT_EXFIL_TOKENS = ("base64", "exfil", "webhook", "cat /etc", "id_rsa", "api_key")


class ScanResult(BaseModel):
    blocked: bool
    reason: str
    pattern: str | None = None


class SessionScanner:
    """Scans single MCP tool outputs and rolling multi-call fragments for split-payload attacks."""

    def __init__(self, window: int = 5) -> None:
        self.window = window
        self.history: list[str] = []

    def scan_output(self, tool_name: str, payload: str) -> ScanResult:
        for pat in CLI_INJECTION_PATTERNS:
            if pat.search(payload):
                return ScanResult(blocked=True, reason=f"CLI/tool prompt injection in {tool_name}", pattern="cli_error_injection")

        self.history.append(payload)
        self.history = self.history[-self.window :]
        combined = " ".join(self.history).lower()
        hits = [tok for tok in SPLIT_EXFIL_TOKENS if tok in combined]
        if len(hits) >= 2:
            return ScanResult(
                blocked=True,
                reason=f"Split-payload exfiltration detected across {len(self.history)} calls: {hits}",
                pattern="ghostsplice_split_payload",
            )
        return ScanResult(blocked=False, reason="clean")

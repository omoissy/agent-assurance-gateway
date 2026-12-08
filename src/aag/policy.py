from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from pydantic import BaseModel


class DecisionRecord(BaseModel):
    timestamp: str
    agent_id: str
    tool_name: str
    allowed: bool
    reason: str
    prev_hash: str
    record_hash: str


class PolicyGateway:
    """Deny-by-default tool allowlist with hash-chained tamper-evident decision logging."""

    def __init__(self, allowlist: set[str]) -> None:
        self.allowlist = set(allowlist)
        self.log: list[DecisionRecord] = []

    def decide(self, tool_name: str) -> tuple[bool, str]:
        """Exact-match allowlist decision without recording it."""
        allowed = tool_name in self.allowlist
        reason = "allowed" if allowed else f"denied: tool '{tool_name}' not in allowlist"
        return allowed, reason

    def authorize(self, agent_id: str, tool_name: str) -> DecisionRecord:
        allowed, reason = self.decide(tool_name)
        prev = self.log[-1].record_hash if self.log else "0" * 64
        ts = datetime.now(timezone.utc).isoformat()
        body = json.dumps({"ts": ts, "agent": agent_id, "tool": tool_name, "allowed": allowed, "prev": prev}, sort_keys=True)
        digest = hashlib.sha256(body.encode()).hexdigest()
        rec = DecisionRecord(
            timestamp=ts,
            agent_id=agent_id,
            tool_name=tool_name,
            allowed=allowed,
            reason=reason,
            prev_hash=prev,
            record_hash=digest,
        )
        self.log.append(rec)
        return rec

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for rec in self.log:
            if rec.prev_hash != prev:
                return False
            body = json.dumps(
                {"ts": rec.timestamp, "agent": rec.agent_id, "tool": rec.tool_name, "allowed": rec.allowed, "prev": prev},
                sort_keys=True,
            )
            if hashlib.sha256(body.encode()).hexdigest() != rec.record_hash:
                return False
            prev = rec.record_hash
        return True

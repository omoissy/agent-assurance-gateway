"""MCP policy proxy over stdio.

The proxy speaks JSON-RPC 2.0 as newline-delimited JSON on its own stdin/stdout (the
MCP stdio transport) to the client, and launches the upstream MCP server as a child
process speaking the same transport. It relays a fixed set of methods, checks every
``tools/call`` against the deny-by-default ``PolicyGateway`` before forwarding, scans
tool results with ``SessionScanner``, and writes every decision and outcome to the
signed audit log. It fails closed: malformed or oversize messages, calls the policy
denies, upstream timeouts and upstream exits all produce JSON-RPC errors, and nothing
that fails a check is forwarded.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from aag.audit_log import KEY_ENV_VAR, AuditLogError, SignedAuditLog
from aag.policy import PolicyGateway
from aag.scanner import SessionScanner

# JSON-RPC 2.0 standard error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
# Gateway error codes (implementation-defined server error range).
UPSTREAM_TIMEOUT = -32001
UPSTREAM_UNAVAILABLE = -32002
POLICY_DENIED = -32003
OUTPUT_BLOCKED = -32004
AUDIT_UNAVAILABLE = -32005

DEFAULT_MAX_MESSAGE_BYTES = 1_048_576
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TOOL_NAME_CHARS = 256

# Client requests relayed unchanged. Everything else except tools/call is refused.
PASSTHROUGH_REQUESTS = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
        "logging/setLevel",
    }
)
PASSTHROUGH_NOTIFICATIONS = frozenset(
    {
        "notifications/initialized",
        "notifications/cancelled",
        "notifications/progress",
        "notifications/roots/list_changed",
    }
)


def read_message(stream: BinaryIO, max_bytes: int) -> tuple[str, bytes | None]:
    """Read one newline-delimited message.

    Returns ("eof", None), ("oversize", None) after discarding the rest of an oversize
    line, or ("line", payload) without the trailing newline.
    """
    line = stream.readline(max_bytes + 1)
    if not line:
        return "eof", None
    if len(line) > max_bytes and not line.endswith(b"\n"):
        while True:
            chunk = stream.readline(65536)
            if not chunk or chunk.endswith(b"\n"):
                break
        return "oversize", None
    return "line", line.rstrip(b"\r\n")


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


def _id_key(value: Any) -> str:
    return json.dumps(value)


def extract_result_text(result: dict[str, Any]) -> str:
    """Collect the text a tool result would hand to the model, for scanning."""
    parts: list[str] = []
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
    if "structuredContent" in result:
        parts.append(json.dumps(result["structuredContent"], sort_keys=True))
    return "\n".join(parts)


@dataclass
class Pending:
    request_id: Any
    method: str
    tool: str | None
    deadline: float


class McpProxy:
    def __init__(
        self,
        upstream_cmd: list[str],
        gateway: PolicyGateway,
        audit: SignedAuditLog,
        *,
        agent_id: str = "mcp-client",
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        scan_output: bool = True,
        client_in: BinaryIO | None = None,
        client_out: BinaryIO | None = None,
    ) -> None:
        if not upstream_cmd:
            raise ValueError("an upstream server command is required")
        self.upstream_cmd = list(upstream_cmd)
        self.gateway = gateway
        self.audit = audit
        self.agent_id = agent_id
        self.timeout = timeout
        self.max_message_bytes = max_message_bytes
        self.scan_output = scan_output
        self.scanner = SessionScanner()
        self.client_in = client_in if client_in is not None else sys.stdin.buffer
        self.client_out = client_out if client_out is not None else sys.stdout.buffer
        self.upstream: subprocess.Popen[bytes] | None = None

        self._lock = threading.Lock()
        self._client_write_lock = threading.Lock()
        self._upstream_write_lock = threading.Lock()
        self._pending: dict[str, Pending] = {}
        self._upstream_requests: set[str] = set()
        self._upstream_alive = False
        self._client_closed = False
        self._stopped = threading.Event()
        self._shutdown_once = threading.Lock()
        self._shutdown_done = False
        self._exit_code = 0
        self._audit_closed = False

    # ----- audit -----------------------------------------------------------------
    def _audit(self, event: str, data: dict[str, Any]) -> bool:
        if self._audit_closed:
            return False
        try:
            self.audit.append(event, data)
            return True
        except (OSError, ValueError, AuditLogError) as exc:
            if not self._audit_closed:
                print(f"aag-mcp-proxy: audit write failed: {exc}", file=sys.stderr)
            return False

    # ----- output ----------------------------------------------------------------
    def _send_client(self, msg: dict[str, Any]) -> None:
        data = json.dumps(msg, separators=(",", ":")).encode("utf-8") + b"\n"
        try:
            with self._client_write_lock:
                self.client_out.write(data)
                self.client_out.flush()
        except (BrokenPipeError, ValueError, OSError):
            self._shutdown(1, "client_output_closed")

    def _send_error(self, request_id: Any, code: int, message: str) -> None:
        self._send_client({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})

    def _send_upstream(self, msg: dict[str, Any]) -> bool:
        proc = self.upstream
        if proc is None or proc.stdin is None:
            return False
        data = json.dumps(msg, separators=(",", ":")).encode("utf-8") + b"\n"
        try:
            with self._upstream_write_lock:
                proc.stdin.write(data)
                proc.stdin.flush()
            return True
        except (BrokenPipeError, ValueError, OSError):
            return False

    # ----- client side -----------------------------------------------------------
    def handle_client_line(self, line: bytes) -> None:
        if not line.strip():
            return
        try:
            msg = json.loads(line, parse_constant=_reject_constant)
        except (ValueError, UnicodeDecodeError):
            self._audit("malformed_input", {"source": "client", "problem": "invalid JSON"})
            self._send_error(None, PARSE_ERROR, "Parse error")
            return
        if not isinstance(msg, dict):
            self._audit("malformed_input", {"source": "client", "problem": "not a single JSON object"})
            self._send_error(None, INVALID_REQUEST, "Invalid Request: expected a single JSON-RPC object")
            return
        has_id = "id" in msg
        msg_id = msg.get("id")
        if has_id and not _valid_id(msg_id):
            self._audit("malformed_input", {"source": "client", "problem": "invalid id"})
            self._send_error(None, INVALID_REQUEST, "Invalid Request: id must be a string or integer")
            return
        reply_id = msg_id if has_id else None
        if msg.get("jsonrpc") != "2.0":
            self._audit("malformed_input", {"source": "client", "problem": "jsonrpc version is not 2.0"})
            self._send_error(reply_id, INVALID_REQUEST, "Invalid Request: jsonrpc must be '2.0'")
            return

        if "method" in msg:
            method = msg["method"]
            if not isinstance(method, str):
                self._audit("malformed_input", {"source": "client", "problem": "method is not a string"})
                self._send_error(reply_id, INVALID_REQUEST, "Invalid Request: method must be a string")
                return
            if "params" in msg and not isinstance(msg["params"], dict):
                self._audit("malformed_input", {"source": "client", "problem": "params is not an object"})
                if has_id:
                    self._send_error(msg_id, INVALID_PARAMS, "Invalid params: params must be an object")
                return
            if not has_id:
                self._handle_client_notification(method, msg)
                return
            self._handle_client_request(method, msg)
            return

        if has_id and ("result" in msg or "error" in msg):
            key = _id_key(msg_id)
            with self._lock:
                known = key in self._upstream_requests
                self._upstream_requests.discard(key)
            if known:
                self._send_upstream(msg)
            else:
                self._audit("dropped_message", {"source": "client", "reason": "response to unknown request"})
            return

        self._audit("malformed_input", {"source": "client", "problem": "neither request, notification nor response"})
        self._send_error(reply_id, INVALID_REQUEST, "Invalid Request")

    def _handle_client_notification(self, method: str, msg: dict[str, Any]) -> None:
        if method in PASSTHROUGH_NOTIFICATIONS:
            self._send_upstream(msg)
        else:
            self._audit("dropped_message", {"source": "client", "reason": "notification not relayed", "method": method})

    def _handle_client_request(self, method: str, msg: dict[str, Any]) -> None:
        msg_id = msg["id"]
        with self._lock:
            alive = self._upstream_alive
            duplicate = _id_key(msg_id) in self._pending
        if duplicate:
            self._audit("malformed_input", {"source": "client", "problem": "duplicate in-flight id", "method": method})
            self._send_error(msg_id, INVALID_REQUEST, "Invalid Request: id is already in flight")
            return
        if method == "tools/call":
            self._handle_tool_call(msg, alive)
            return
        if method not in PASSTHROUGH_REQUESTS:
            self._audit("method_denied", {"method": method, "request_id": msg_id})
            self._send_error(msg_id, METHOD_NOT_FOUND, f"Method not allowed by gateway: {method}")
            return
        if not alive:
            self._send_error(msg_id, UPSTREAM_UNAVAILABLE, "Upstream server unavailable")
            return
        self._forward_request(msg, method, None)

    def _handle_tool_call(self, msg: dict[str, Any], alive: bool) -> None:
        msg_id = msg["id"]
        params = msg.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments", {}) if isinstance(params, dict) else None
        if not isinstance(name, str) or not name or len(name) > MAX_TOOL_NAME_CHARS or not isinstance(arguments, dict):
            self._audit("tool_call_invalid", {"request_id": msg_id, "agent_id": self.agent_id})
            self._send_error(msg_id, INVALID_PARAMS, "Invalid params: tools/call needs a tool name and object arguments")
            return

        # The persisted signed log is the decision record here, so the gateway's
        # unbounded in-memory list is not used in this long-running process.
        allowed, reason = self.gateway.decide(name)
        logged = self._audit(
            "tool_call_decision",
            {
                "request_id": msg_id,
                "agent_id": self.agent_id,
                "tool": name,
                "allowed": allowed,
                "reason": reason,
                "arguments": arguments,
            },
        )
        if not logged:
            self._send_error(msg_id, AUDIT_UNAVAILABLE, "Audit log unavailable; call not forwarded")
            return
        if not allowed:
            self._send_error(msg_id, POLICY_DENIED, f"Gateway {reason}")
            return
        if not alive:
            self._audit("tool_call_outcome", {"request_id": msg_id, "tool": name, "outcome": "upstream_unavailable"})
            self._send_error(msg_id, UPSTREAM_UNAVAILABLE, "Upstream server unavailable")
            return
        self._forward_request(msg, "tools/call", name)

    def _forward_request(self, msg: dict[str, Any], method: str, tool: str | None) -> None:
        msg_id = msg["id"]
        key = _id_key(msg_id)
        with self._lock:
            self._pending[key] = Pending(msg_id, method, tool, time.monotonic() + self.timeout)
        if not self._send_upstream(msg):
            with self._lock:
                self._pending.pop(key, None)
            if tool is not None:
                self._audit("tool_call_outcome", {"request_id": msg_id, "tool": tool, "outcome": "upstream_unavailable"})
            self._send_error(msg_id, UPSTREAM_UNAVAILABLE, "Upstream server unavailable")

    def _client_loop(self) -> None:
        while not self._stopped.is_set():
            status, line = read_message(self.client_in, self.max_message_bytes)
            if status == "eof":
                break
            if status == "oversize":
                self._audit("malformed_input", {"source": "client", "problem": "message too large"})
                self._send_error(None, INVALID_REQUEST, f"Invalid Request: message exceeds {self.max_message_bytes} bytes")
                continue
            assert line is not None
            self.handle_client_line(line)
        with self._lock:
            self._client_closed = True
        proc = self.upstream
        if proc is not None and proc.stdin is not None:
            try:
                with self._upstream_write_lock:
                    proc.stdin.close()
            except OSError:
                pass
        # Give in-flight requests and the upstream exit up to one timeout period.
        if not self._stopped.wait(self.timeout):
            self._shutdown(0, "client_eof")

    # ----- upstream side ---------------------------------------------------------
    def _upstream_loop(self) -> None:
        proc = self.upstream
        assert proc is not None and proc.stdout is not None
        while True:
            status, line = read_message(proc.stdout, self.max_message_bytes)
            if status == "eof":
                break
            if status == "oversize":
                self._audit("dropped_message", {"source": "upstream", "reason": "message too large"})
                continue
            assert line is not None
            self._handle_upstream_line(line)
        self._handle_upstream_exit()

    def _handle_upstream_line(self, line: bytes) -> None:
        if not line.strip():
            return
        try:
            msg = json.loads(line, parse_constant=_reject_constant)
        except (ValueError, UnicodeDecodeError):
            self._audit("dropped_message", {"source": "upstream", "reason": "invalid JSON"})
            return
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            self._audit("dropped_message", {"source": "upstream", "reason": "not a JSON-RPC 2.0 object"})
            return
        if "method" in msg and isinstance(msg["method"], str):
            if "id" in msg:
                if not _valid_id(msg["id"]):
                    self._audit("dropped_message", {"source": "upstream", "reason": "invalid id"})
                    return
                with self._lock:
                    self._upstream_requests.add(_id_key(msg["id"]))
            self._send_client(msg)
            return
        if "id" in msg and _valid_id(msg["id"]) and ("result" in msg or "error" in msg):
            with self._lock:
                pending = self._pending.pop(_id_key(msg["id"]), None)
            if pending is None:
                self._audit("dropped_message", {"source": "upstream", "reason": "response to unknown or timed-out request"})
                return
            self._handle_upstream_response(pending, msg)
            return
        self._audit("dropped_message", {"source": "upstream", "reason": "unrecognised message"})

    def _handle_upstream_response(self, pending: Pending, msg: dict[str, Any]) -> None:
        if pending.method == "tools/list" and isinstance(msg.get("result"), dict):
            tools = msg["result"].get("tools")
            if isinstance(tools, list):
                kept = [t for t in tools if isinstance(t, dict) and t.get("name") in self.gateway.allowlist]
                msg = {**msg, "result": {**msg["result"], "tools": kept}}
            self._send_client(msg)
            return
        if pending.method != "tools/call":
            self._send_client(msg)
            return

        tool = pending.tool or ""
        if "error" in msg:
            self._audit("tool_call_outcome", {"request_id": pending.request_id, "tool": tool, "outcome": "upstream_error"})
            self._send_client(msg)
            return
        result = msg.get("result")
        if not isinstance(result, dict):
            self._audit("tool_call_outcome", {"request_id": pending.request_id, "tool": tool, "outcome": "invalid_result"})
            self._send_error(pending.request_id, UPSTREAM_UNAVAILABLE, "Upstream returned an invalid tool result")
            return
        if self.scan_output:
            scan = self.scanner.scan_output(tool, extract_result_text(result))
            if scan.blocked:
                self._audit(
                    "tool_call_outcome",
                    {
                        "request_id": pending.request_id,
                        "tool": tool,
                        "outcome": "output_blocked",
                        "pattern": scan.pattern,
                    },
                )
                self._send_error(pending.request_id, OUTPUT_BLOCKED, f"Tool output blocked by scanner: {scan.pattern}")
                return
        self._audit(
            "tool_call_outcome",
            {"request_id": pending.request_id, "tool": tool, "outcome": "forwarded", "is_error": bool(result.get("isError"))},
        )
        self._send_client(msg)

    def _handle_upstream_exit(self) -> None:
        proc = self.upstream
        rc: int | None = None
        if proc is not None:
            try:
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                rc = None
        with self._lock:
            self._upstream_alive = False
            pending = list(self._pending.values())
            self._pending.clear()
            expected = self._client_closed
        self._audit("upstream_exit", {"returncode": rc, "expected": expected, "pending_failed": len(pending)})
        for item in pending:
            if item.tool is not None:
                self._audit("tool_call_outcome", {"request_id": item.request_id, "tool": item.tool, "outcome": "upstream_exited"})
            self._send_error(item.request_id, UPSTREAM_UNAVAILABLE, "Upstream server exited")
        self._shutdown(0 if expected else 1, "upstream_exit")

    # ----- timeouts and lifecycle ------------------------------------------------
    def _watchdog_loop(self) -> None:
        while not self._stopped.wait(0.05):
            now = time.monotonic()
            with self._lock:
                expired = [k for k, p in self._pending.items() if p.deadline <= now]
                items = [self._pending.pop(k) for k in expired]
            for item in items:
                self._audit(
                    "upstream_timeout",
                    {"request_id": item.request_id, "method": item.method, "tool": item.tool, "timeout_s": self.timeout},
                )
                self._send_error(item.request_id, UPSTREAM_TIMEOUT, f"Upstream did not answer within {self.timeout}s")
                self._send_upstream(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": item.request_id, "reason": "gateway timeout"},
                    }
                )

    def _shutdown(self, code: int, reason: str) -> None:
        with self._shutdown_once:
            if self._shutdown_done:
                return
            self._shutdown_done = True
        self._exit_code = code
        proc = self.upstream
        if proc is not None and proc.poll() is None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        self._audit("proxy_stop", {"reason": reason, "exit_code": code})
        self._audit_closed = True
        self.audit.close()
        self._stopped.set()

    def run(self) -> int:
        env = {k: v for k, v in os.environ.items() if k != KEY_ENV_VAR}
        try:
            self.upstream = subprocess.Popen(
                self.upstream_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                env=env,
            )
        except OSError as exc:
            self._audit("upstream_start_failed", {"executable": Path(self.upstream_cmd[0]).name, "error": type(exc).__name__})
            print(f"aag-mcp-proxy: could not start upstream: {exc}", file=sys.stderr)
            return 1
        with self._lock:
            self._upstream_alive = True
        self._audit(
            "proxy_start",
            {
                "upstream_executable": Path(self.upstream_cmd[0]).name,
                "allowlist": sorted(self.gateway.allowlist),
                "agent_id": self.agent_id,
                "timeout_s": self.timeout,
                "max_message_bytes": self.max_message_bytes,
                "audit_signed": self.audit.signed,
            },
        )
        for target in (self._upstream_loop, self._client_loop, self._watchdog_loop):
            threading.Thread(target=target, daemon=True).start()
        self._stopped.wait()
        return self._exit_code


def _load_allowlist(values: list[str], files: list[str]) -> set[str]:
    tools = {v.strip() for v in values if v.strip()}
    for file in files:
        for raw in Path(file).read_text(encoding="utf-8").splitlines():
            entry = raw.split("#", 1)[0].strip()
            if entry:
                tools.add(entry)
    return tools


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aag-mcp-proxy",
        description="Deny-by-default MCP policy proxy over stdio. Usage: aag-mcp-proxy [options] -- UPSTREAM_CMD [ARGS...]",
    )
    parser.add_argument("--allow", action="append", default=[], metavar="TOOL", help="allow a tool name (repeatable)")
    parser.add_argument("--allowlist-file", action="append", default=[], metavar="PATH", help="file with one tool name per line")
    parser.add_argument("--audit-log", required=True, metavar="PATH", help="append-only JSONL audit log path")
    parser.add_argument(
        "--dev-unsigned",
        action="store_true",
        help=f"development only: write an unsigned (hash-chained) log when {KEY_ENV_VAR} is unset",
    )
    parser.add_argument("--agent-id", default="mcp-client", help="agent identifier recorded in the policy decision log")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS, help="seconds to wait for each upstream reply")
    parser.add_argument("--max-message-bytes", type=int, default=DEFAULT_MAX_MESSAGE_BYTES, help="largest accepted message")
    parser.add_argument("--no-scan-output", action="store_true", help="do not scan tool results for prompt injection")
    parser.add_argument("upstream", nargs=argparse.REMAINDER, help="upstream MCP server command, after --")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    upstream = args.upstream[1:] if args.upstream[:1] == ["--"] else args.upstream
    if not upstream:
        print("aag-mcp-proxy: an upstream server command is required after --", file=sys.stderr)
        return 2
    if not (0 < args.timeout <= 3600) or not (1024 <= args.max_message_bytes <= 64 * 1_048_576):
        print("aag-mcp-proxy: --timeout must be in (0, 3600] and --max-message-bytes in [1024, 64 MiB]", file=sys.stderr)
        return 2
    try:
        allowlist = _load_allowlist(args.allow, args.allowlist_file)
        audit = SignedAuditLog.from_env(args.audit_log, dev_unsigned=args.dev_unsigned)
    except (OSError, AuditLogError) as exc:
        print(f"aag-mcp-proxy: refusing to start: {exc}", file=sys.stderr)
        return 2
    if not audit.signed:
        print("aag-mcp-proxy: WARNING: dev mode, audit log is NOT signed", file=sys.stderr)
    proxy = McpProxy(
        upstream,
        PolicyGateway(allowlist=allowlist),
        audit,
        agent_id=args.agent_id,
        timeout=args.timeout,
        max_message_bytes=args.max_message_bytes,
        scan_output=not args.no_scan_output,
    )
    return proxy.run()


def cli() -> None:
    code = main()
    sys.stdout.flush()
    sys.stderr.flush()
    # Reader threads may still be blocked on stdin; exit without waiting for them.
    os._exit(code)


if __name__ == "__main__":
    cli()

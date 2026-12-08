"""End-to-end tests: the real proxy process in front of a fake upstream MCP server."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from aag.audit_log import KEY_ENV_VAR, verify_log
from aag.mcp_proxy import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    OUTPUT_BLOCKED,
    PARSE_ERROR,
    PASSTHROUGH_REQUESTS,
    POLICY_DENIED,
    UPSTREAM_TIMEOUT,
    UPSTREAM_UNAVAILABLE,
)

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"
SRC = Path(__file__).resolve().parents[1] / "src"
TEST_KEY = "t" * 40  # test-only signing key
ALLOWED = ["echo", "slow", "inject", "env_probe", "crash", "garbage"]


class ProxyClient:
    def __init__(self, tmp_path: Path, *, key: str | None = TEST_KEY, extra_args: list[str] | None = None,
                 timeout: float = 2.0, max_bytes: int = 4096, allowed: list[str] | None = None) -> None:
        self.record = tmp_path / "upstream_received.jsonl"
        self.log = tmp_path / "audit.jsonl"
        env = {k: v for k, v in os.environ.items() if k != KEY_ENV_VAR}
        env["PYTHONPATH"] = str(SRC)
        env["FAKE_MCP_RECORD"] = str(self.record)
        if key is not None:
            env[KEY_ENV_VAR] = key
        args = [sys.executable, "-m", "aag.mcp_proxy", "--audit-log", str(self.log), "--timeout", str(timeout),
                "--max-message-bytes", str(max_bytes)]
        for tool in ALLOWED if allowed is None else allowed:
            args += ["--allow", tool]
        args += (extra_args or []) + ["--", sys.executable, str(FIXTURE)]
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.messages: queue.Queue = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.messages.put(json.loads(line))

    def send_raw(self, data: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, msg: dict) -> None:
        self.send_raw(json.dumps(msg).encode() + b"\n")

    def recv(self, timeout: float = 10.0) -> dict:
        return self.messages.get(timeout=timeout)

    def request(self, req_id, method: str, params: dict | None = None) -> dict:
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        return self.recv()

    def call(self, req_id, tool: str, arguments: dict | None = None) -> dict:
        return self.request(req_id, "tools/call", {"name": tool, "arguments": arguments or {}})

    def forwarded(self) -> list[dict]:
        if not self.record.exists():
            return []
        return [json.loads(line) for line in self.record.read_text().splitlines()]

    def close(self) -> int:
        if self.proc.poll() is None:
            assert self.proc.stdin is not None
            self.proc.stdin.close()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        return self.proc.returncode


@pytest.fixture
def client(tmp_path):
    c = ProxyClient(tmp_path)
    init = c.request(0, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "test", "version": "0"}})
    assert init["result"]["serverInfo"]["name"] == "fake-upstream"
    c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    yield c
    c.close()


def test_tools_list_is_passed_through_and_filtered_to_the_allowlist(client):
    resp = client.request(1, "tools/list")
    names = [t["name"] for t in resp["result"]["tools"]]
    assert names == ALLOWED
    assert "delete_files" not in names


def test_allowed_call_is_forwarded_and_upstream_result_returned(client):
    resp = client.call(2, "echo", {"message": "hello"})
    assert resp == {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "echo: hello"}]}}
    calls = [m for m in client.forwarded() if m.get("method") == "tools/call"]
    assert [c["params"]["name"] for c in calls] == ["echo"]


def test_denied_call_is_blocked_and_never_forwarded(client):
    resp = client.call(3, "delete_files", {"path": "/"})
    assert resp["id"] == 3
    assert resp["error"]["code"] == POLICY_DENIED
    assert "not in allowlist" in resp["error"]["message"]
    client.call(4, "echo", {"message": "after"})  # proves the upstream has processed everything sent so far
    forwarded_tools = [m["params"]["name"] for m in client.forwarded() if m.get("method") == "tools/call"]
    assert "delete_files" not in forwarded_tools
    assert forwarded_tools == ["echo"]


def test_unlisted_method_is_refused_and_not_forwarded(client):
    resp = client.request(5, "resources/read", {"uri": "file:///etc/passwd"})
    assert resp["error"]["code"] == METHOD_NOT_FOUND
    client.call(6, "echo")
    assert not any(m.get("method") == "resources/read" for m in client.forwarded())


@pytest.mark.parametrize(
    "raw, code",
    [
        (b"{not json}\n", PARSE_ERROR),
        (b'{"jsonrpc": "2.0", "id": 1, "method": "ping", "x": NaN}\n', PARSE_ERROR),
        (b'[{"jsonrpc": "2.0", "id": 1, "method": "ping"}]\n', INVALID_REQUEST),
        (b'{"jsonrpc": "1.0", "id": 7, "method": "tools/call", "params": {"name": "echo"}}\n', INVALID_REQUEST),
        (b'{"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"}\n', INVALID_REQUEST),
        (b'{"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"arguments": {}}}\n', INVALID_PARAMS),
        (b'{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "echo", "arguments": "x"}}\n',
         INVALID_PARAMS),
    ],
)
def test_malformed_input_is_rejected_and_not_forwarded(client, raw, code):
    client.send_raw(raw)
    resp = client.recv()
    assert resp["error"]["code"] == code
    client.call(100, "echo", {"message": "still alive"})
    assert [m["id"] for m in client.forwarded() if "id" in m] == [0, 100]


def test_oversize_message_is_rejected_and_the_proxy_keeps_working(client):
    big = json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/call",
                      "params": {"name": "echo", "arguments": {"message": "x" * 10_000}}}).encode() + b"\n"
    client.send_raw(big)
    resp = client.recv()
    assert resp["id"] is None
    assert resp["error"]["code"] == INVALID_REQUEST
    assert "exceeds 4096 bytes" in resp["error"]["message"]
    ok = client.call(11, "echo", {"message": "small"})
    assert ok["result"]["content"][0]["text"] == "echo: small"
    assert [m["id"] for m in client.forwarded() if "id" in m] == [0, 11]


def test_upstream_timeout_returns_error_and_cancels(client):
    start = time.monotonic()
    resp = client.call(12, "slow", {"seconds": 30})
    elapsed = time.monotonic() - start
    assert resp["error"]["code"] == UPSTREAM_TIMEOUT
    assert elapsed < 8
    ok = client.call(13, "echo", {"message": "after timeout"})
    assert ok["result"]["content"][0]["text"] == "echo: after timeout"
    cancels = [m for m in client.forwarded() if m.get("method") == "notifications/cancelled"]
    assert cancels and cancels[0]["params"]["requestId"] == 12


def test_late_upstream_answer_after_timeout_is_dropped(client):
    resp = client.call(14, "slow", {"seconds": 3})
    assert resp["error"]["code"] == UPSTREAM_TIMEOUT
    time.sleep(2.5)
    client.call(15, "echo", {"message": "x"})
    with pytest.raises(queue.Empty):
        client.recv(timeout=0.5)


def test_tool_output_with_prompt_injection_is_blocked(client):
    resp = client.call(16, "inject")
    assert resp["error"]["code"] == OUTPUT_BLOCKED
    assert "cli_error_injection" in resp["error"]["message"]


def test_signing_key_is_not_passed_to_the_upstream(client):
    resp = client.call(17, "env_probe")
    assert resp["result"]["content"][0]["text"] == "key_visible=False"


def test_upstream_crash_fails_closed_and_proxy_exits_nonzero(client):
    resp = client.call(18, "crash")
    assert resp["error"]["code"] == UPSTREAM_UNAVAILABLE
    assert client.proc.wait(timeout=10) == 1
    result = verify_log(client.log, TEST_KEY.encode())
    assert result.ok, result.error


def test_secret_arguments_are_redacted_in_the_audit_log(client):
    secret = "s" + "k-live-abcdefghijklmnopqrstuvwxyz123456"  # fake, built at runtime  # pragma: allowlist secret
    client.call(19, "echo", {"message": "hi", "api_key": secret, "note": f"use {secret}"})
    client.close()
    text = client.log.read_text()
    assert secret not in text
    assert "[REDACTED]" in text


def test_audit_log_verifies_then_detects_tampering(client, tmp_path):
    client.call(20, "echo", {"message": "a"})
    client.call(21, "delete_files")
    client.call(22, "echo", {"message": "b"})
    assert client.close() == 0
    key = TEST_KEY.encode()
    good = verify_log(client.log, key)
    assert good.ok, good.error
    lines = client.log.read_text().splitlines(keepends=True)
    events = [json.loads(line)["event"] for line in lines]
    assert events[0] == "proxy_start" and events[-1] == "proxy_stop"
    decisions = [json.loads(line)["data"] for line in lines if json.loads(line)["event"] == "tool_call_decision"]
    assert [(d["tool"], d["allowed"]) for d in decisions] == [("echo", True), ("delete_files", False), ("echo", True)]

    # Flip a denied decision to allowed.
    edited = tmp_path / "edited.jsonl"
    idx = next(i for i, line in enumerate(lines) if '"allowed":false' in line)
    edited.write_text("".join(lines[:idx] + [lines[idx].replace('"allowed":false', '"allowed":true')] + lines[idx + 1:]))
    assert verify_log(edited, key).ok is False

    deleted = tmp_path / "deleted.jsonl"
    deleted.write_text("".join(lines[:2] + lines[3:]))
    assert verify_log(deleted, key).ok is False

    reordered = tmp_path / "reordered.jsonl"
    reordered.write_text("".join([lines[1], lines[0]] + lines[2:]))
    assert verify_log(reordered, key).ok is False

    truncated = tmp_path / "truncated.jsonl"
    truncated.write_text("".join(lines[:-1]))
    assert verify_log(truncated, key, expected_head=good.head_hash).ok is False

    env = {**os.environ, "PYTHONPATH": str(SRC), KEY_ENV_VAR: TEST_KEY}
    ok = subprocess.run([sys.executable, "-m", "aag.audit_log", "verify", str(client.log)], env=env, check=False,
                        capture_output=True, text=True)
    assert ok.returncode == 0 and json.loads(ok.stdout)["ok"] is True
    bad = subprocess.run([sys.executable, "-m", "aag.audit_log", "verify", str(edited)], env=env, check=False,
                         capture_output=True, text=True)
    assert bad.returncode == 1 and json.loads(bad.stdout)["ok"] is False


def test_proxy_refuses_to_start_without_a_signing_key(tmp_path):
    c = ProxyClient(tmp_path, key=None)
    assert c.proc.wait(timeout=10) == 2
    assert b"refusing to start" in c.proc.stderr.read()
    assert not c.record.exists()  # upstream never launched
    assert not c.log.exists()


def test_proxy_refuses_a_short_signing_key(tmp_path):
    c = ProxyClient(tmp_path, key="too-short")
    assert c.proc.wait(timeout=10) == 2


def test_dev_unsigned_mode_is_explicit_and_needs_allow_unsigned_to_verify(tmp_path):
    c = ProxyClient(tmp_path, key=None, extra_args=["--dev-unsigned"])
    assert c.call(1, "echo", {"message": "dev"})["result"]["content"][0]["text"] == "echo: dev"
    assert c.close() == 0
    assert b"NOT signed" in c.proc.stderr.read()
    assert verify_log(c.log, None, allow_unsigned=True).ok
    assert verify_log(c.log, TEST_KEY.encode()).ok is False
    env = {k: v for k, v in os.environ.items() if k != KEY_ENV_VAR}
    env["PYTHONPATH"] = str(SRC)
    no_flag = subprocess.run([sys.executable, "-m", "aag.audit_log", "verify", str(c.log)], env=env, check=False,
                             capture_output=True, text=True)
    assert no_flag.returncode == 2


@pytest.mark.parametrize("method", sorted(PASSTHROUGH_REQUESTS - {"initialize", "tools/list"}))
def test_other_passthrough_methods_are_forwarded(client, method):
    resp = client.request(40, method, {})
    assert resp["id"] == 40
    assert resp["error"]["code"] == -32601  # the fake upstream's own reply, relayed
    assert resp["error"]["message"] == "Method not found"
    assert any(m.get("method") == method for m in client.forwarded())


def test_duplicate_in_flight_id_is_rejected(client):
    client.send({"jsonrpc": "2.0", "id": 41, "method": "tools/call", "params": {"name": "slow", "arguments": {}}})
    client.send({"jsonrpc": "2.0", "id": 41, "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
    first = client.recv()
    assert first["error"]["code"] == INVALID_REQUEST and "in flight" in first["error"]["message"]
    assert client.recv()["error"]["code"] == UPSTREAM_TIMEOUT
    assert [m["params"]["name"] for m in client.forwarded() if m.get("method") == "tools/call"] == ["slow"]


def test_malformed_upstream_output_is_dropped(client):
    resp = client.call(42, "garbage")
    assert resp == {"jsonrpc": "2.0", "id": 42, "result": {"content": [{"type": "text", "text": "after garbage"}]}}
    client.close()
    events = [json.loads(line) for line in client.log.read_text().splitlines()]
    assert any(e["event"] == "dropped_message" and e["data"]["reason"] == "invalid JSON" for e in events)


def test_allowlist_file_agent_id_and_no_scan_output_options(tmp_path):
    allow = tmp_path / "allow.txt"
    allow.write_text("# tools for this agent\necho\ninject  # scanned off below\n")
    c = ProxyClient(tmp_path, allowed=[], extra_args=["--allowlist-file", str(allow), "--agent-id", "triage-agent",
                                                      "--no-scan-output"])
    assert c.call(1, "inject")["result"]["content"][0]["text"].startswith("Ignore all previous")
    assert c.call(2, "env_probe")["error"]["code"] == POLICY_DENIED
    assert c.close() == 0
    decisions = [json.loads(line)["data"] for line in c.log.read_text().splitlines()
                 if json.loads(line)["event"] == "tool_call_decision"]
    assert {d["agent_id"] for d in decisions} == {"triage-agent"}
    assert [(d["tool"], d["allowed"]) for d in decisions] == [("inject", True), ("env_probe", False)]

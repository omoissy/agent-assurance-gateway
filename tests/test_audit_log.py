from __future__ import annotations

import io
import itertools
import json
import os
import stat

import pytest

from aag.audit_log import (
    KEY_ENV_VAR,
    AuditLogCorruptError,
    MissingAuditKeyError,
    SignedAuditLog,
    load_key_from_env,
    verify_log,
)
from aag.mcp_proxy import AUDIT_UNAVAILABLE, POLICY_DENIED, McpProxy, read_message
from aag.policy import PolicyGateway
from aag.redact import REDACTED, redact

KEY = b"k" * 32
# Fake secret-shaped strings, assembled at runtime so secret scanners do not flag the source.
FAKE_AWS_ID = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
FAKE_GH_TOKEN = "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz0123"
FAKE_JWT = "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjM0NTYifQ.abcdefghijklmnop"
FAKE_PEM = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIabc\n-----END RSA " + "PRIVATE KEY-----"
FAKE_SK = "s" + "k-abcdefghijklmnopqrstu"
OTHER_KEY = b"x" * 32


def write_log(path, n=4, key=KEY):
    log = SignedAuditLog(path, key)
    for i in range(n):
        log.append("tool_call_decision", {"tool": f"t{i}", "allowed": i % 2 == 0})
    log.close()
    return path.read_text().splitlines(keepends=True)


def test_records_are_chained_and_signed(tmp_path):
    lines = write_log(tmp_path / "a.jsonl")
    recs = [json.loads(line) for line in lines]
    assert [r["seq"] for r in recs] == [0, 1, 2, 3]
    assert recs[0]["prev_hash"] == "0" * 64
    for prev, cur in itertools.pairwise(recs):
        assert cur["prev_hash"] == prev["hash"]
    assert all(r["signed"] and len(r["sig"]) == 64 for r in recs)
    result = verify_log(tmp_path / "a.jsonl", KEY)
    assert result.ok and result.records == 4 and result.head_hash == recs[-1]["hash"]


def test_wrong_key_fails_verification(tmp_path):
    write_log(tmp_path / "a.jsonl")
    result = verify_log(tmp_path / "a.jsonl", OTHER_KEY)
    assert not result.ok and "signature" in result.error


def test_recomputed_chain_without_key_is_detected(tmp_path):
    """An attacker who edits a record and recomputes the hashes still lacks the HMAC key."""
    import hashlib

    path = tmp_path / "a.jsonl"
    lines = write_log(path)
    recs = [json.loads(line) for line in lines]
    recs[1]["data"]["allowed"] = True
    prev = recs[0]["hash"]
    for rec in recs[1:]:
        rec["prev_hash"] = prev
        body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
        rec["hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest()
        prev = rec["hash"]
    path.write_text("".join(json.dumps(r) + "\n" for r in recs))
    assert verify_log(path, None, allow_unsigned=True).ok  # the chain alone is consistent again
    assert verify_log(path, KEY).ok is False  # the signatures are not


@pytest.mark.parametrize(
    "tamper",
    [
        lambda ls: ls[:1] + [ls[1].replace('"t1"', '"t9"')] + ls[2:],  # edit
        lambda ls: ls[:1] + ls[2:],  # delete from the middle
        lambda ls: ls[1:],  # delete the first record
        lambda ls: [ls[1], ls[0]] + ls[2:],  # reorder
        lambda ls: ls[:2] + [ls[1]] + ls[2:],  # duplicate / insert
        lambda ls: ls[:-1] + [ls[-1].rstrip("\n")],  # incomplete final line
        lambda ls: ls[:1] + ["not json\n"] + ls[1:],  # junk line
    ],
)
def test_tampering_is_detected(tmp_path, tamper):
    path = tmp_path / "a.jsonl"
    lines = write_log(path)
    path.write_text("".join(tamper(lines)))
    assert verify_log(path, KEY).ok is False


def test_truncation_is_detected_only_with_expected_head(tmp_path):
    path = tmp_path / "a.jsonl"
    lines = write_log(path)
    head = verify_log(path, KEY).head_hash
    path.write_text("".join(lines[:-1]))
    assert verify_log(path, KEY).ok is True
    assert verify_log(path, KEY, expected_head=head).ok is False


def test_existing_valid_log_is_resumed(tmp_path):
    path = tmp_path / "a.jsonl"
    write_log(path, n=2)
    log = SignedAuditLog(path, KEY)
    rec = log.append("proxy_start", {})
    log.close()
    assert rec["seq"] == 2
    assert verify_log(path, KEY).records == 3


def test_tampered_log_is_not_appended_to(tmp_path):
    path = tmp_path / "a.jsonl"
    lines = write_log(path)
    path.write_text("".join(lines[:1] + lines[2:]))
    with pytest.raises(AuditLogCorruptError):
        SignedAuditLog(path, KEY)


def test_log_file_is_owner_only(tmp_path):
    path = tmp_path / "a.jsonl"
    write_log(path, n=1)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_missing_or_short_key_is_refused(tmp_path, monkeypatch):
    monkeypatch.delenv(KEY_ENV_VAR, raising=False)
    with pytest.raises(MissingAuditKeyError):
        load_key_from_env()
    with pytest.raises(MissingAuditKeyError):
        SignedAuditLog.from_env(tmp_path / "a.jsonl")
    with pytest.raises(MissingAuditKeyError):
        SignedAuditLog(tmp_path / "a.jsonl", None)
    with pytest.raises(MissingAuditKeyError):
        SignedAuditLog(tmp_path / "a.jsonl", b"short")
    with pytest.raises(MissingAuditKeyError):
        verify_log(tmp_path / "a.jsonl", None)
    monkeypatch.setenv(KEY_ENV_VAR, "short")
    with pytest.raises(MissingAuditKeyError):
        load_key_from_env()
    assert not (tmp_path / "a.jsonl").exists()


def test_unsigned_mode_only_when_explicit(tmp_path, monkeypatch):
    monkeypatch.delenv(KEY_ENV_VAR, raising=False)
    log = SignedAuditLog.from_env(tmp_path / "a.jsonl", dev_unsigned=True)
    assert log.signed is False
    rec = log.append("proxy_start", {})
    log.close()
    assert rec["sig"] is None and rec["signed"] is False


def test_redaction_masks_secret_keys_and_values():
    data = {
        "query": "status",
        "password": "hunter2",  # pragma: allowlist secret
        "API-Key": "abc",
        "headers": {"Authorization": "Bearer abc.def.ghi"},
        "note": "token " + FAKE_AWS_ID + " and " + FAKE_GH_TOKEN + " here",
        "jwt": "x " + FAKE_JWT + " y",
        "key_pem": FAKE_PEM,
        "slack": "xo" + "xb-1234567890-abcdefghij",
        "header_line": "Authorization: Bearer abcdefghijklmnop",
        "long": "a" * 500,
        "items": list(range(60)),
    }
    out = redact(data)
    assert out["query"] == "status"
    assert out["password"] == REDACTED
    assert out["API-Key"] == REDACTED
    assert out["headers"]["Authorization"] == REDACTED
    assert "AKIA" not in out["note"] and "ghp_" not in out["note"]
    assert "eyJ" not in out["jwt"]
    assert "MIIabc" not in out["key_pem"]
    assert "xoxb-" not in out["slack"]
    assert "abcdefghijklmnop" not in out["header_line"]
    assert len(out["long"]) < 260
    assert len(out["items"]) == 51
    assert data["password"] == "hunter2"  # input not mutated  # pragma: allowlist secret


def test_redaction_is_applied_on_append(tmp_path):
    path = tmp_path / "a.jsonl"
    log = SignedAuditLog(path, KEY)
    log.append("tool_call_decision", {"arguments": {"client_secret": "s3cr3t-value", "q": FAKE_SK}})  # pragma: allowlist secret
    log.close()
    text = path.read_text()
    assert "s3cr3t-value" not in text and FAKE_SK not in text


def test_read_message_limits_size_and_resyncs():
    stream = io.BytesIO(b"x" * 50 + b"\n" + b'{"ok":1}\n' + b"y" * 10 + b"\n")
    assert read_message(stream, 20) == ("oversize", None)
    assert read_message(stream, 20) == ("line", b'{"ok":1}')
    assert read_message(stream, 20) == ("line", b"y" * 10)
    assert read_message(stream, 20) == ("eof", None)
    exact = io.BytesIO(b"z" * 20 + b"\n")
    assert read_message(exact, 20) == ("line", b"z" * 20)


class _FailingAudit:
    signed = True

    def append(self, event, data=None):
        raise OSError("disk full")

    def close(self):
        pass


class _MemoryAudit:
    signed = True

    def __init__(self):
        self.records = []

    def append(self, event, data=None):
        self.records.append((event, data))

    def close(self):
        pass


def _proxy(audit):
    out = io.BytesIO()
    proxy = McpProxy(["unused"], PolicyGateway({"echo"}), audit, client_in=io.BytesIO(), client_out=out)
    return proxy, out


def test_tool_call_is_not_forwarded_when_the_audit_log_cannot_be_written():
    proxy, out = _proxy(_FailingAudit())
    proxy.handle_client_line(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}')
    resp = json.loads(out.getvalue())
    assert resp["error"]["code"] == AUDIT_UNAVAILABLE


def test_denied_decision_is_audited_before_the_error_is_returned():
    audit = _MemoryAudit()
    proxy, out = _proxy(audit)
    proxy.handle_client_line(
        b'{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"shell","arguments":{"token":"t"}}}'
    )
    assert json.loads(out.getvalue())["error"]["code"] == POLICY_DENIED
    event, data = audit.records[0]
    assert event == "tool_call_decision" and data["allowed"] is False and data["tool"] == "shell"

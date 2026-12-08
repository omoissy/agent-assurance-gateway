"""Persisted, hash-chained and HMAC-signed audit log (append-only JSONL).

Each line is one JSON record. A record's ``hash`` is the SHA-256 of its canonical
JSON body (every field except ``hash`` and ``sig``), and the body includes the
previous record's hash and a sequence number, so edits, deletions, insertions and
reordering break the chain. ``sig`` is HMAC-SHA256 over ``hash`` with a key read
from an environment variable, so the chain cannot be recomputed without the key.

Removing records from the end of the file leaves a valid shorter chain. That is only
detectable by comparing the final hash against a value recorded elsewhere
(``expected_head``).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aag.redact import redact

KEY_ENV_VAR = "AAG_AUDIT_HMAC_KEY"
MIN_KEY_BYTES = 32
GENESIS_HASH = "0" * 64
RECORD_FIELDS = frozenset({"seq", "ts", "event", "data", "prev_hash", "signed", "hash", "sig"})


class AuditLogError(Exception):
    """Base class for audit log failures."""


class MissingAuditKeyError(AuditLogError):
    """Raised when no usable signing key is configured and unsigned mode was not requested."""


class AuditLogCorruptError(AuditLogError):
    """Raised when an existing log fails verification and therefore cannot be appended to."""


def load_key_from_env(env: dict[str, str] | None = None) -> bytes:
    env = os.environ if env is None else env
    raw = env.get(KEY_ENV_VAR, "")
    key = raw.encode("utf-8")
    if not raw:
        raise MissingAuditKeyError(
            f"{KEY_ENV_VAR} is not set. Set it to a random secret of at least {MIN_KEY_BYTES} bytes, "
            "or run in explicit unsigned dev mode."
        )
    if len(key) < MIN_KEY_BYTES:
        raise MissingAuditKeyError(f"{KEY_ENV_VAR} must be at least {MIN_KEY_BYTES} bytes long")
    return key


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def _record_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(body)).hexdigest()


def _sign(key: bytes, record_hash: str) -> str:
    return hmac.new(key, record_hash.encode("ascii"), hashlib.sha256).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    records: int
    head_hash: str
    signatures_checked: bool
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "records": self.records,
            "head_hash": self.head_hash,
            "signatures_checked": self.signatures_checked,
            "error": self.error,
        }


def verify_log(
    path: str | Path,
    key: bytes | None,
    *,
    allow_unsigned: bool = False,
    expected_head: str | None = None,
) -> VerifyResult:
    """Verify every record of the log at ``path``.

    With a key, every record must carry a valid signature. Without a key, only the hash
    chain is checked, and only when ``allow_unsigned`` is set explicitly.
    """
    if key is None and not allow_unsigned:
        raise MissingAuditKeyError("a signing key is required to verify signatures (or pass allow_unsigned)")
    sigs = key is not None
    prev = GENESIS_HASH
    count = 0

    def fail(msg: str) -> VerifyResult:
        return VerifyResult(False, count, prev, sigs, f"line {count + 1}: {msg}")

    if not Path(path).is_file():
        return VerifyResult(False, 0, prev, sigs, "log file not found")
    with open(path, "rb") as handle:
        for raw in handle:
            if not raw.endswith(b"\n"):
                return fail("incomplete final line")
            try:
                rec = json.loads(raw)
            except ValueError:
                return fail("not valid JSON")
            if not isinstance(rec, dict) or set(rec) != RECORD_FIELDS:
                return fail("unexpected record fields")
            if rec["seq"] != count:
                return fail(f"sequence {rec['seq']!r} out of order, expected {count}")
            if rec["prev_hash"] != prev:
                return fail("previous-hash link broken (record edited, removed, inserted or reordered)")
            body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
            try:
                computed = _record_hash(body)
            except ValueError:
                return fail("record body not canonically serialisable")
            if not hmac.compare_digest(computed, str(rec["hash"])):
                return fail("record hash mismatch (record edited)")
            if sigs:
                if rec["signed"] is not True or not isinstance(rec["sig"], str):
                    return fail("record is not signed")
                if not hmac.compare_digest(_sign(key, computed), rec["sig"]):
                    return fail("signature mismatch (wrong key or forged record)")
            prev = computed
            count += 1
    if expected_head is not None and not hmac.compare_digest(prev, expected_head):
        return VerifyResult(False, count, prev, sigs, "head hash does not match expected value (log truncated?)")
    return VerifyResult(True, count, prev, sigs)


class SignedAuditLog:
    """Append-only audit log. Resumes an existing file only if it verifies."""

    def __init__(self, path: str | Path, key: bytes | None, *, dev_unsigned: bool = False) -> None:
        if key is None and not dev_unsigned:
            raise MissingAuditKeyError(f"no signing key; set {KEY_ENV_VAR} or enable explicit unsigned dev mode")
        if key is not None and len(key) < MIN_KEY_BYTES:
            raise MissingAuditKeyError(f"signing key must be at least {MIN_KEY_BYTES} bytes long")
        self.path = Path(path)
        self._key = key
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS_HASH
        if self.path.exists() and self.path.stat().st_size > 0:
            unsigned_mode = key is None
            result = verify_log(self.path, key, allow_unsigned=unsigned_mode)
            if not result.ok:
                raise AuditLogCorruptError(f"existing audit log failed verification: {result.error}")
            self._seq = result.records
            self._prev = result.head_hash
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self._fh = os.fdopen(fd, "ab")

    @classmethod
    def from_env(cls, path: str | Path, *, dev_unsigned: bool = False) -> SignedAuditLog:
        if dev_unsigned and not os.environ.get(KEY_ENV_VAR):
            return cls(path, None, dev_unsigned=True)
        return cls(path, load_key_from_env())

    @property
    def signed(self) -> bool:
        return self._key is not None

    @property
    def head_hash(self) -> str:
        return self._prev

    def append(self, event: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        """Redact ``data``, chain and sign it, and append it durably to the file."""
        with self._lock:
            body = {
                "seq": self._seq,
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": event,
                "data": redact(data or {}),
                "prev_hash": self._prev,
                "signed": self._key is not None,
            }
            digest = _record_hash(body)
            record = {**body, "hash": digest, "sig": _sign(self._key, digest) if self._key else None}
            self._fh.write(_canonical(record) + b"\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._seq += 1
            self._prev = digest
            return record

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aag-audit", description="Verify an Agent Assurance Gateway audit log.")
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help=f"verify the hash chain and HMAC signatures (key from {KEY_ENV_VAR})")
    v.add_argument("path")
    v.add_argument("--expected-head", help="final record hash recorded elsewhere, to detect truncation")
    v.add_argument(
        "--allow-unsigned",
        action="store_true",
        help=f"if {KEY_ENV_VAR} is unset, check the hash chain only (for dev-mode logs)",
    )
    args = parser.parse_args(argv)

    try:
        key = load_key_from_env()
    except MissingAuditKeyError as exc:
        if not args.allow_unsigned:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        key = None
    result = verify_log(args.path, key, allow_unsigned=args.allow_unsigned, expected_head=args.expected_head)
    print(json.dumps(result.as_dict(), indent=2))
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())

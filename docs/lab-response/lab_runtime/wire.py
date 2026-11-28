"""Standard-library signed transport shared by manager and lab service."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sqlite3
import time
import uuid
from pathlib import Path

MAX_BODY = 2_000_000
MAX_RECORDS = 256


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _invalid_constant(value):
    raise ValueError("nonfinite JSON constant")


def _message(timestamp, nonce, body):
    return b"lab-ingest-v1\n" + str(timestamp).encode() + b"\n" + nonce.encode() + b"\n" + body


def sign_envelope(batch, secret, *, now=None):
    body = canonical(batch)
    if len(body) > MAX_BODY or len(secret) < 32:
        raise ValueError("batch too large or signing key too short")
    timestamp, nonce = int(time.time() if now is None else now), uuid.uuid4().hex
    return {
        "timestamp": timestamp,
        "nonce": nonce,
        "body_b64": base64.b64encode(body).decode("ascii"),
        "signature": hmac.new(
            secret.encode(), _message(timestamp, nonce, body), hashlib.sha256
        ).hexdigest(),
    }


def verify_envelope(envelope, secret, nonce_db, *, now=None):
    """Authenticate exact raw bytes before parsing; persist nonce claims across restarts."""
    if (
        not isinstance(envelope, dict)
        or set(envelope)
        != {
            "timestamp",
            "nonce",
            "body_b64",
            "signature",
        }
        or len(secret) < 32
    ):
        raise ValueError("invalid signed envelope")
    now = time.time() if now is None else now
    timestamp, nonce = envelope["timestamp"], envelope["nonce"]
    if type(timestamp) is not int or abs(now - timestamp) > 90:
        raise ValueError("signed timestamp outside 90-second freshness bound")
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("invalid nonce")
    if not isinstance(envelope["body_b64"], str) or len(envelope["body_b64"]) > 2_666_672:
        raise ValueError("signed body too large")
    try:
        body = base64.b64decode(envelope["body_b64"], validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid base64 body") from exc
    expected = hmac.new(
        secret.encode(), _message(timestamp, nonce, body), hashlib.sha256
    ).hexdigest()
    if not isinstance(envelope["signature"], str) or not hmac.compare_digest(
        expected,
        envelope["signature"],
    ):
        raise ValueError("invalid ingest signature")
    if len(body) > MAX_BODY:
        raise ValueError("signed body too large")
    try:
        parsed = json.loads(body, parse_constant=_invalid_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid signed JSON") from exc
    nonce_db = Path(nonce_db)
    nonce_db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(nonce_db, timeout=15) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS ingest_nonces(nonce TEXT PRIMARY KEY, received REAL)"
        )
        db.execute("DELETE FROM ingest_nonces WHERE received<?", (now - 180,))
        try:
            db.execute("INSERT INTO ingest_nonces VALUES (?,?)", (nonce, now))
        except sqlite3.IntegrityError as exc:
            raise ValueError("ingest nonce already used") from exc
    return parsed

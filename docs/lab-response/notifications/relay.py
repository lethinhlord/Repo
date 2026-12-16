"""Publish selected, committed SOC response events to an n8n webhook."""

import argparse
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

AUTHORITIES = {"AI_AUTO_LAB", "HUMAN_APPROVED"}
INCIDENT = re.compile(r"INC-[A-Z0-9-]{3,75}")
OPERATION = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
FINAL_RECEIPTS = {"APPLIED", "ROLLED_BACK", "FAILED", "ROLLBACK_FAILED", "NO_MUTATION"}
BATCH = 128
SCHEMA = """
CREATE TABLE IF NOT EXISTS checkpoints (
    stream TEXT PRIMARY KEY, cursor INTEGER NOT NULL, anchor TEXT
);
CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (
    key TEXT PRIMARY KEY, payload TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    due REAL NOT NULL DEFAULT 0, message_id INTEGER, chat_id INTEGER
);
"""


def event(incident, operation, authority, status, at, action=None):
    if not isinstance(incident, str) or not INCIDENT.fullmatch(incident):
        return None
    if operation is not None and (
        not isinstance(operation, str) or not OPERATION.fullmatch(operation)
    ):
        return None
    key = f"{operation or incident}:{status}"
    return {
        "event_key": key,
        "incident_id": incident,
        "operation_id": operation,
        "authority": authority,
        "status": status,
        "action": action if action in {"block_ip", "disable_account", "quarantine_host"} else None,
        "recorded_at_utc": datetime.fromtimestamp(at, UTC).isoformat(timespec="seconds"),
    }


def audit_event(row):
    body = json.loads(row["body"])
    if row["event"] == "DECISION":
        family = body.get("family")
        needs_review = (
            family == "account" and "account_requires_operator_approval" in body.get("reasons", [])
        ) or (family == "c2" and body.get("disposition") == "ASSISTED")
        if (
            body.get("disposition") == "ASSISTED"
            and body.get("development_prediction") == 1
            and needs_review
        ):
            return event(body.get("incident_id"), None, None, "REVIEW_REQUIRED", row["at"])
        return None
    authority = body.get("authority")
    if authority in AUTHORITIES and body.get("operation_id"):
        return event(
            body.get("incident_id"), body["operation_id"], authority,
            "QUEUED", row["at"], body.get("action"),
        )
    return None


def receipt_event(row):
    body = json.loads(row["body"])
    job = json.loads(row["job"])
    authority = job.get("authority")
    status = body.get("status")
    if authority not in AUTHORITIES or status not in FINAL_RECEIPTS:
        return None
    if row["job_status"] == "ROLLBACK_FAILED" and status == "ROLLED_BACK":
        return None
    # A stored receipt arriving after rollback may have been deliberately ignored by the controller.
    if status in {"APPLIED", "FAILED"} and row["job_status"] == "ROLLED_BACK":
        rollback = json.loads(row["rollback"]) if row["rollback"] else None
        if rollback is not None and row["id"] > rollback["id"]:
            return None
    return event(
        job.get("incident_id"), row["operation"], authority, status, row["at"], job.get("action")
    )


def open_source(path):
    connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=4)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def prepare_queue(store):
    store.executescript(SCHEMA)
    with store:
        store.execute("BEGIN IMMEDIATE")
        if "chat_id" not in {column[1] for column in store.execute("PRAGMA table_info(outbox)")}:
            store.execute("ALTER TABLE outbox ADD COLUMN chat_id INTEGER")
        store.execute(
            "CREATE INDEX IF NOT EXISTS outbox_telegram_message ON outbox(chat_id, message_id)"
        )


def read_new(source, store, *, skip_history=False, replay_incident=None):
    store.execute("BEGIN IMMEDIATE")
    try:
        source.execute("BEGIN")
        queued = 0
        for stream in ("audit", "receipts"):
            checkpoint = store.execute(
                "SELECT cursor,anchor FROM checkpoints WHERE stream=?", (stream,)
            ).fetchone()
            first = source.execute(
                f"SELECT id, at, body FROM {stream} ORDER BY id LIMIT 1"
            ).fetchone()
            anchor = sha256(repr(tuple(first)).encode()).hexdigest() if first else None
            if checkpoint and checkpoint[1] and anchor != checkpoint[1]:
                raise ValueError("controller database changed; review checkpoints and restart")
            if checkpoint:
                cursor = checkpoint[0]
            elif skip_history:
                cursor = source.execute(f"SELECT coalesce(max(id),0) FROM {stream}").fetchone()[0]
            else:
                cursor = 0

            if stream == "audit":
                rows = source.execute(
                    "SELECT id,at,event,body FROM audit WHERE id>? "
                    "AND event IN ('DECISION','JOB_CREATED') ORDER BY id LIMIT ?", (cursor, BATCH)
                ).fetchall()
                transform = audit_event
            else:
                rows = source.execute(
                    """SELECT r.id,r.operation,r.at,r.body,j.body AS job,j.status AS job_status,
                          (SELECT json_object('id',x.id) FROM receipts x
                           WHERE x.operation=r.operation
                             AND json_extract(x.body,'$.status')='ROLLED_BACK'
                           ORDER BY x.id DESC LIMIT 1) AS rollback
                       FROM receipts r JOIN jobs j ON j.id=r.operation
                       WHERE r.id>? ORDER BY r.id LIMIT ?""", (cursor, BATCH)
                ).fetchall()
                transform = receipt_event
            for row in rows:
                payload = transform(row)
                if payload:
                    payload["log_table"] = stream
                    payload["log_row_id"] = row["id"]
                if payload and replay_incident:
                    if payload["incident_id"] != replay_incident:
                        payload = None
                    else:
                        payload["delivery_mode"] = "EVIDENCE_REPLAY"
                if payload:
                    queued += store.execute(
                        "INSERT OR IGNORE INTO outbox(key,payload) VALUES (?,?)",
                        (payload["event_key"], json.dumps(payload, ensure_ascii=False)),
                    ).rowcount
                cursor = row["id"]
            store.execute(
                "INSERT INTO checkpoints VALUES (?,?,?) ON CONFLICT(stream) DO UPDATE SET "
                "cursor=excluded.cursor, anchor=excluded.anchor", (stream, cursor, anchor)
            )
            # Receipts must follow creation of their job, including during a backlog.
            if stream == "audit" and len(rows) == BATCH:
                break
        source.rollback()
        store.commit()
        return queued
    except BaseException:
        source.rollback()
        store.rollback()
        raise


def validate_url(url):
    parsed = urllib.parse.urlsplit(url)
    if (
        not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment
        or not parsed.path.startswith("/webhook/")
        or (parsed.scheme != "https" and not (
            parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "::1"}
        ))
    ):
        raise ValueError("use HTTPS or the n8n loopback production webhook")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def sender(url, secret):
    validate_url(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def send(payload):
        request = urllib.request.Request(
            url, data=payload.encode("utf-8"),
            headers={"Content-Type": "application/json", "X-SOC-Notify-Key": secret},
            method="POST",
        )
        with opener.open(request, timeout=8) as response:
            ack = json.loads(response.read(4096))
        message_id = ack.get("message_id")
        if ack.get("ok") is not True or type(message_id) is not int or message_id <= 0:
            raise ValueError("missing Telegram send confirmation")
        chat_id = ack.get("chat_id")
        if chat_id is not None and (type(chat_id) is not int or not chat_id):
            raise ValueError("invalid Telegram chat identity")
        return message_id, chat_id

    return send


def dispatch(store, send, limit=16):
    sent = 0
    for _ in range(limit):
        now = time.time()
        with store:
            store.execute("BEGIN IMMEDIATE")
            queued = store.execute(
                "SELECT key,payload,attempts FROM outbox WHERE message_id IS NULL AND due<=? "
                "AND NOT EXISTS (SELECT 1 FROM outbox earlier WHERE earlier.rowid<outbox.rowid "
                "AND earlier.message_id IS NULL AND json_extract(earlier.payload,'$.incident_id')"
                "=json_extract(outbox.payload,'$.incident_id')) ORDER BY rowid LIMIT 1",
                (now,),
            ).fetchone()
            if not queued:
                break
            key, payload, retries = queued
            # Reserve across sends. A crash after provider acceptance can still duplicate once.
            store.execute("UPDATE outbox SET due=? WHERE key=?", (now + 60, key))
        try:
            message_id, chat_id = send(payload)
        except (OSError, ValueError, AttributeError):
            with store:
                store.execute(
                    "UPDATE outbox SET attempts=?,due=? WHERE key=?",
                    (retries + 1, time.time() + min(300, 2 ** min(retries + 1, 9)), key),
                )
        else:
            with store:
                store.execute(
                    "UPDATE outbox SET message_id=?,chat_id=? WHERE key=?",
                    (message_id, chat_id, key),
                )
            sent += 1
    return sent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--queue", required=True, type=Path)
    parser.add_argument("--url")
    parser.add_argument("--secret-file", type=Path)
    delivery = parser.add_mutually_exclusive_group()
    delivery.add_argument("--start-now", action="store_true", help="skip existing events")
    delivery.add_argument("--inspect-only", action="store_true", help="queue without sending")
    delivery.add_argument("--replay-incident", help="send one historical incident to a test chat")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if args.source.resolve() == args.queue.resolve():
        parser.error("queue and controller database must be distinct")
    if args.replay_incident and not INCIDENT.fullmatch(args.replay_incident):
        parser.error("invalid incident identifier")
    if not args.inspect_only and not (args.url and args.secret_file):
        parser.error("the webhook URL and credential file are required to send")
    os.umask(0o077)
    send = None
    if not args.inspect_only:
        secret = args.secret_file.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{24,128}", secret):
            parser.error("invalid n8n webhook credential format")
        send = sender(args.url, secret)
    with closing(open_source(args.source)) as source, closing(sqlite3.connect(args.queue)) as store:
        prepare_queue(store)
        if args.replay_incident:
            mode = f"delivery-replay:{args.replay_incident}"
        else:
            mode = "live" if send else "replay"
        with store:
            store.execute("INSERT OR IGNORE INTO config VALUES ('mode',?)", (mode,))
            if store.execute("SELECT value FROM config WHERE key='mode'").fetchone() != (mode,):
                parser.error("use a separate queue for historical replay and live delivery")
        initialized = store.execute("SELECT 1 FROM checkpoints LIMIT 1").fetchone()
        if mode == "live" and not args.start_now and not initialized:
            parser.error("use --start-now for the first live start to skip historical delivery")
        checkpoints = "SELECT stream,cursor FROM checkpoints ORDER BY stream"
        scan_to_end = bool(args.replay_incident or (args.once and args.inspect_only))
        while True:
            before = store.execute(checkpoints).fetchall() if scan_to_end else []
            queued = read_new(
                source, store, skip_history=args.start_now, replay_incident=args.replay_incident
            )
            sent = dispatch(store, send) if send else 0
            pending = store.execute(
                "SELECT count(*) FROM outbox WHERE message_id IS NULL"
            ).fetchone()[0]
            if queued or sent or args.once:
                print(f"queued={queued} sent={sent} pending={pending}", flush=True)
            if scan_to_end:
                after = store.execute(checkpoints).fetchall()
                if before != after:
                    continue
                if args.replay_incident:
                    if pending:
                        raise SystemExit("replay delivery pending; retry with the same queue")
                    delivered = store.execute(
                        "SELECT count(*) FROM outbox WHERE message_id IS NOT NULL"
                    ).fetchone()[0]
                    if not delivered:
                        raise SystemExit("no relevant notification was found for this incident")
                    print(f"replay delivered={delivered}", flush=True)
                return
            if args.once:
                return
            time.sleep(2)


if __name__ == "__main__":
    main()

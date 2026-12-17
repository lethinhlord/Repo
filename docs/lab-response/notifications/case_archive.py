"""Build redacted, reproducible TXT files from a single incident's evidence."""

import json
import re
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
from secrets import token_hex

from relay import INCIDENT, OPERATION, open_source

from evidence import EVENT_KINDS, related_logs

ARCHIVE_STATES = ("ROLLED_BACK", "FAILED", "ROLLBACK_FAILED", "NO_MUTATION")
JOB_STATES = ("QUEUED", "DELIVERED", "PREPARED", "APPLIED", *ARCHIVE_STATES)
AUDIT_KINDS = ("DECISION", "JOB_CREATED", "CONTRADICTORY_ENDPOINT_RECEIPT")
ACTION_CODES = ("block_ip", "disable_account", "quarantine_host")
AUTHORITY_CODES = ("AI_AUTO_LAB", "HUMAN_APPROVED")
REASON = re.compile(r"[A-Za-z0-9_:-]{1,110}", re.ASCII)
PART_LIMIT = 1_000_000


def multipart(data):
    boundary = "datn-" + token_hex(16)
    filename, content = data["document"]
    chunks = []
    for key, value in data.items():
        if key == "document":
            continue
        if isinstance(value, (dict, list, bool)):
            value = json.dumps(value, ensure_ascii=False)
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n'
            f"{value}\r\n".encode()
        )
    assert re.fullmatch(r"[A-Z0-9._-]+\.txt", filename)
    chunks.append((
        f'--{boundary}\r\nContent-Disposition: form-data; name="document"; '
        f'filename="{filename}"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'
    ).encode())
    chunks.extend((content, f"\r\n--{boundary}--\r\n".encode()))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def timestamp(at):
    return datetime.fromtimestamp(at, UTC).isoformat(timespec="milliseconds")


def case_audit(source, incident):
    with closing(open_source(source)) as db:
        jobs = db.execute(
            "SELECT id,action,status,body FROM jobs WHERE json_extract(body,'$.incident_id')=? "
            "ORDER BY rowid", (incident,),
        ).fetchall()
        op_ids = [job["id"] for job in jobs if OPERATION.fullmatch(job["id"])
                  and json.loads(job["body"]).get("authority") in AUTHORITY_CODES]
        remarks = []
        for row in db.execute(
            "SELECT id,at,event,body FROM audit WHERE event IN (?, ?, ?) "
            "AND json_extract(body,'$.incident_id')=? ORDER BY id", (*AUDIT_KINDS, incident),
        ):
            body = json.loads(row["body"])
            if body.get("operation_id") and body["operation_id"] not in op_ids:
                continue
            details = []
            for key in ("disposition", "status", "authority"):
                value = body.get(key)
                if isinstance(value, str) and REASON.fullmatch(value):
                    details.append(f"{key}={value}")
            disposition_reasons = [
                reason for reason in body.get("reasons", []) if isinstance(reason, str)
                and REASON.fullmatch(reason)
            ]
            if disposition_reasons:
                details.append("reasons=" + ", ".join(disposition_reasons))
            extra = f" · {' · '.join(details)}" if details else ""
            remarks.append(f"#{row['id']}  {timestamp(row['at'])}  {row['event']}{extra}")
        operations = []
        for job in jobs:
            operation = job["id"]
            if operation not in op_ids:
                continue
            authority = json.loads(job["body"])["authority"]
            action = job["action"] if job["action"] in ACTION_CODES else "UNKNOWN"
            status = job["status"] if job["status"] in JOB_STATES else "UNKNOWN"
            operations.append(f"{operation} · {action} · {authority} · {status}")
            for row in db.execute(
                "SELECT id,at,body FROM receipts WHERE operation=? ORDER BY id", (operation,)
            ):
                body = json.loads(row["body"])
                if body.get("status") in JOB_STATES:
                    operations.append(f"  #{row['id']}  {timestamp(row['at'])}  {body['status']}")
    return remarks, operations


def archive_payload(event, source, live, record, summary_lines, routing, title_time):
    incident = event["incident_id"]
    assert INCIDENT.fullmatch(incident)
    notes, activities = case_audit(source, incident)
    total, queried, rows = related_logs(live, record, limit=None)
    mode = "PHÁT LẠI BẰNG CHỨNG" if event.get("delivery_mode") == "EVIDENCE_REPLAY" else "SOC-AI LIVE"
    lines = [
        f"HỒ SƠ SỰ CỐ {incident} · {title_time}", mode,
        f"Mốc xuất  {event['status']} · {event['recorded_at_utc']}",
        "Tệp tổng hợp các trường phục vụ đối chiếu. Log gốc, SID, nội dung tự do "
        "và dữ liệu xác thực lưu tại SOC-AI.",
        *summary_lines, "", "NHẬT KÝ ĐIỀU PHỐI TELEGRAM (UTC)", *routing, "",
        "NHẬT KÝ CONTROL / AUDIT (UTC)", *notes, "",
        "TÁC VỤ VÀ BIÊN NHẬN EXECUTOR (GIỜ GHI TẠI CONTROL, UTC)", *activities,
        "", "NHẬT KÝ NGUỒN WAZUH (UTC)",
        f"Đối chiếu được {len(rows)}/{total} tham chiếu; số tham chiếu đã tra: {queried or 0}.",
    ]
    if live is None:
        lines.append("Chưa cấu hình kho live.sqlite3 tương ứng cho sự cố.")
    lines.extend(
        f"{index}. {EVENT_KINDS.get(kind, 'Sự kiện khác')}\n{line}"
        for index, (kind, line) in enumerate(rows, 1)
    )
    chunks = []
    buffer = bytearray()
    content = ("\n".join(lines) + "\n").encode("utf-8")
    for line in content.splitlines(keepends=True):
        if len(buffer) + len(line) > PART_LIMIT and buffer:
            chunks.append(bytes(buffer))
            buffer.clear()
        buffer.extend(line)
    if buffer:
        chunks.append(bytes(buffer))
    return [
        (f"{incident}-{event['status']}-{i:02}.txt", chunk, sha256(chunk).hexdigest())
        for i, chunk in enumerate(chunks, 1)
    ]

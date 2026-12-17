"""Serve read-only incident views and record operator coordination in Telegram."""

import argparse
import json
import math
import os
import re
import sqlite3
import ssl
import time
import urllib.error
import urllib.request
from contextlib import closing, suppress
from datetime import UTC, datetime, timedelta, timezone
from html import escape
from pathlib import Path

from case_archive import ARCHIVE_STATES, archive_payload, multipart
from relay import INCIDENT, OPERATION, NoRedirect, open_source

from evidence import EVENT_KINDS, related_logs, representative, summary

STATUSES = {
    "REVIEW_REQUIRED": "Cần xem xét",
    "QUEUED": "Đã cấp tác vụ",
    "PREPARED": "Executor đang chuẩn bị",
    "APPLIED": "Executor báo đã áp dụng",
    "ROLLED_BACK": "Executor báo đã hoàn tác",
    "FAILED": "Thực thi lỗi",
    "ROLLBACK_FAILED": "Hoàn tác lỗi",
    "NO_MUTATION": "Kết thúc, máy đích không thay đổi",
}
ACTIONS = {
    "block_ip": "Chặn kết nối tới địa chỉ đích bằng Windows Firewall",
    "disable_account": "Vô hiệu hóa tài khoản Windows đã được xác minh",
    "quarantine_host": "Áp dụng cô lập máy trạm theo phạm vi của bộ điều khiển",
}
ANALYSTS = {"kien": "Kiên", "thinh": "Thịnh"}
MITRE = {
    "c2": "MITRE ATT&CK T1071.001 (Application Layer Protocol: Web Protocols)",
    "account": "MITRE ATT&CK T1110.001 (Brute Force: Password Guessing)",
}
# Display labels only: the keys are the controller's internal authority codes and stay unchanged.
AUTHORITY = {"AI_AUTO_LAB": "AI tự động phản ứng", "HUMAN_APPROVED": "Người vận hành phê duyệt"}
# Display labels for the controller's approval blocker codes. The codes themselves are
# internal policy keys and are never rewritten; unknown codes are shown as received.
REASON_LABELS = {
    "risk_below_lab_floor": "điểm rủi ro dưới ngưỡng tự động",
    "model_probability_below_lab_floor": "xác suất mô hình dưới ngưỡng tự động",
    "outside_development_feature_support": "ngoài miền dữ liệu huấn luyện",
    "lab_shadow": "chế độ giám sát, chưa bật phản ứng tự động",
    "incomplete_evidence": "bằng chứng chưa đầy đủ",
    "context_unavailable": "chưa có ngữ cảnh máy trạm",
    "fewer_than_two_observed_sources": "ít hơn hai nguồn quan sát độc lập",
    "incident_not_fresh": "sự cố đã quá hạn xử lý",
    "asset_not_enrolled": "máy trạm chưa đăng ký",
    "executor_not_ready": "Executor chưa sẵn sàng",
    "unproven_target": "chưa chứng minh được đích",
    "missing_native_windows_security": "thiếu nhật ký Windows Security",
    "schema_mismatch": "sai phiên bản đặc trưng",
    "unknown_family": "không xác định họ sự cố",
    "account_requires_operator_approval": "tài khoản cần người vận hành duyệt",
}
REASON_CODE = re.compile(r"\b(" + "|".join(sorted(REASON_LABELS, key=len, reverse=True)) + r")\b")


def reason_text(text):
    """Render internal reason codes inside a message as operator-facing labels."""
    return REASON_CODE.sub(lambda match: REASON_LABELS[match.group(1)], str(text))
SOURCE = {
    "sysmon": "Sysmon", "windows_security": "Windows Security",
    "suricata": "Suricata", "suricata-eve": "Suricata EVE", "wazuh": "Wazuh",
}
TELEMETRY_FIELDS = {
    "c2": (
        ("outbound_connection_count", "Kết nối đi"),
        ("http_transaction_count", "Giao dịch HTTP"),
        ("suricata_alert_count", "Cảnh báo Suricata"),
    ),
    "account": (
        ("failed_login_count", "Đăng nhập thất bại"),
        ("successful_login_count", "Đăng nhập thành công"),
        ("unique_target_account_count", "Số tài khoản đích"),
    ),
}
CALLBACK = re.compile(
    r"datn:(status|incident|logs|openlog|archive|ai|human|kien|thinh|done|confirm|cancel|"
    r"approve|confirm_approve|reject|unblock|confirm_unblock|raw\d{1,3})"
    r"(?::([1-9]\d{0,13}))?"
)
PAGE_SIZE = 5
VIETNAM = timezone(timedelta(hours=7))
SCHEMA = """
CREATE TABLE IF NOT EXISTS routing (
    chat INTEGER NOT NULL, incident TEXT NOT NULL, state TEXT NOT NULL,
    assignee INTEGER, role TEXT, decided_at TEXT NOT NULL,
    PRIMARY KEY (chat, incident)
);
CREATE TABLE IF NOT EXISTS routing_audit (
    chat INTEGER NOT NULL, incident TEXT NOT NULL, state TEXT NOT NULL, actor INTEGER NOT NULL,
    assignee INTEGER, at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS poll_state (id INTEGER PRIMARY KEY CHECK(id=1), offset INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS log_views (
    chat INTEGER NOT NULL, anchor INTEGER NOT NULL, message_id INTEGER NOT NULL,
    PRIMARY KEY (chat, anchor)
);
CREATE TABLE IF NOT EXISTS archive_cursor (
    queue TEXT NOT NULL, chat INTEGER NOT NULL, last_message INTEGER NOT NULL,
    PRIMARY KEY (queue, chat)
);
CREATE TABLE IF NOT EXISTS archive_requests (
    chat INTEGER NOT NULL, anchor INTEGER NOT NULL,
    reason TEXT NOT NULL, completed INTEGER NOT NULL,
    PRIMARY KEY (chat, anchor, reason)
);
CREATE TABLE IF NOT EXISTS archive_parts (
    chat INTEGER NOT NULL, anchor INTEGER NOT NULL, reason TEXT NOT NULL, part INTEGER NOT NULL,
    filename TEXT NOT NULL, content BLOB NOT NULL, digest TEXT NOT NULL, message_id INTEGER,
    PRIMARY KEY (chat, anchor, reason, part)
);
"""


def now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def iso_timestamp(value):
    if not isinstance(value, str):
        return "chưa có"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return "chưa có"
    return parsed.astimezone(UTC).isoformat(timespec="seconds") if parsed.tzinfo else "chưa có"


def local_timestamp(value):
    utc = iso_timestamp(value)
    if utc == "chưa có":
        return "chưa có thời điểm ghi nhận"
    converted = datetime.fromisoformat(utc).astimezone(VIETNAM)
    return converted.strftime("%d/%m/%Y %H:%M:%S UTC+07")


def number(value, high):
    return type(value) in (float, int) and 0 <= value <= high and math.isfinite(value)


def fmt_score(value):
    return f"{value:.4f}" if number(value, 1) else "chưa có"


def sources(values):
    return ", ".join(SOURCE[value] for value in values if value in SOURCE) or "chưa có"


class TelegramError(OSError):
    def __init__(self, code, *, description=""):
        self.code = code
        self.unchanged = "message is not modified" in description
        self.missing_message = "message to edit not found" in description
        super().__init__(f"Telegram HTTP {code}")


class ControlError(Exception):
    """A rejection returned by the lab control service."""


def control_client(url, ca_cert, token):
    """Scoped approver client: review, approve and roll back already-decided incidents.

    Returns a callable (route, body) -> parsed JSON, or None when the bot is run
    without an approver credential, in which case the approval buttons stay disabled.
    """
    if not (url and ca_cert and token):
        return None
    base = url.rstrip("/")
    context = ssl.create_default_context(cafile=str(ca_cert))

    def call(route, body):
        message = json.dumps(body, allow_nan=False).encode()
        request = urllib.request.Request(
            base + route, data=message,
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, context=context, timeout=30) as response:
                return json.loads(response.read(1024 * 1024 + 1))
        except urllib.error.HTTPError as error:
            detail = ""
            with suppress(OSError, ValueError):
                detail = json.loads(error.read(4096)).get("detail", "")
            raise ControlError(detail or f"HTTP {error.code}") from None
        except (OSError, ValueError):
            raise ControlError("không gọi được dịch vụ điều khiển") from None

    return call


def telegram(token):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(method, data):
        encoded, content_type = (
            multipart(data) if method == "sendDocument" else
            (json.dumps(data).encode(), "application/json")
        )
        try:
            request = urllib.request.Request(
                f"https://api.telegram.org/bot{token}/{method}",
                data=encoded, headers={"Content-Type": content_type}, method="POST",
            )
            with opener.open(request, timeout=18) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as error:
            description = ""
            if method == "editMessageText" and error.code == 400:
                with suppress(OSError, ValueError):
                    description = json.loads(error.read(4096)).get("description", "").casefold()
            raise TelegramError(error.code, description=description) from None
        except (OSError, ValueError):
            raise TelegramError(0) from None
        if payload.get("ok") is not True:
            raise TelegramError(payload.get("error_code", 0))
        return payload["result"]

    return call


def lookup(streams, chat, message):
    matches = []
    for queue, source in streams:
        try:
            with closing(open_source(queue)) as db:
                rows = db.execute(
                    "SELECT payload FROM outbox WHERE chat_id=? AND message_id=? LIMIT 2",
                    (chat, message),
                ).fetchall()
        except sqlite3.OperationalError as error:
            if "no such column: chat_id" in str(error):
                continue
            raise
        matches.extend((json.loads(row["payload"]), source) for row in rows)
    return matches[0] if len(matches) == 1 else None


def read_case(source, event):
    incident_id = event["incident_id"]
    operation = event.get("operation_id")
    if not INCIDENT.fullmatch(incident_id) or (operation and not OPERATION.fullmatch(operation)):
        raise ValueError("invalid recorded references")
    with closing(open_source(source)) as db:
        db.execute("BEGIN")
        row = db.execute(
            "SELECT body,decision FROM incidents WHERE id=?", (incident_id,)
        ).fetchone()
        record = json.loads(row["body"]) if row else {}
        decision = json.loads(row["decision"]) if row and row["decision"] else {}
        job = None
        if operation:
            job = db.execute("SELECT id,body,status FROM jobs WHERE id=?", (operation,)).fetchone()
        elif decision.get("operation_id"):
            job = db.execute(
                "SELECT id,body,status FROM jobs WHERE id=?", (decision["operation_id"],)
            ).fetchone()
        if event["status"] == "REVIEW_REQUIRED" and not job:
            job = db.execute(
                "SELECT id,body,status FROM jobs WHERE json_extract(body,'$.incident_id')=? "
                "ORDER BY rowid DESC LIMIT 1", (incident_id,),
            ).fetchone()
        job_doc = json.loads(job["body"]) if job else {}
        if job and job_doc.get("incident_id") != incident_id:
            job, job_doc = None, {}
        receipts = []
        if job:
            receipts = db.execute(
                "SELECT id,body FROM receipts WHERE operation=? ORDER BY id DESC LIMIT 12",
                (job["id"],),
            ).fetchall()
    return record, decision, job, job_doc, list(reversed(receipts))


OOD_FEATURE = re.compile(r"[a-z0-9_]{1,64}", re.ASCII)


def ood_lines(decision):
    """A probability outside the development support is an extrapolation, not accuracy."""
    if "outside_development_feature_support" not in (decision.get("reasons") or []):
        return []
    features = [
        name for name in decision.get("out_of_distribution_features") or []
        if isinstance(name, str) and OOD_FEATURE.fullmatch(name)
    ][:6]
    lines = ["Cảnh báo · Ngoài miền dữ liệu huấn luyện: xác suất chỉ tham khảo, "
             "không phải độ chính xác của hệ thống"]
    if features:
        lines.append("Đặc trưng ngoài miền · " + ", ".join(features))
    return lines


def context(record, decision):
    observation = record.get("incident", {})
    families = {"c2": "HTTP C2", "account": "Tài khoản Windows"}
    family = families.get(decision.get("family"), "chưa có")
    severity = observation.get("base_severity")
    execution = str(decision.get("n8n_execution_id") or "")
    quality = observation.get("observation_quality")
    refs = observation.get("raw_refs") or []
    fields = observation.get("features") or {}
    counters = [
        f"{label}: {value:g}"
        for key, label in TELEMETRY_FIELDS.get(decision.get("family"), ())
        if number(value := fields.get(key), 10_000_000)
    ]
    lines = ["", "Đánh giá", f"Họ sự cố · {family}"]
    if decision.get("family") in MITRE:
        lines.append("Kỹ thuật · " + MITRE[decision["family"]])
    lines.append(f"Risk · {fmt_score(decision.get('risk'))}")
    if number(decision.get("probability_malicious"), 1):
        lines.append(f"Xác suất · {fmt_score(decision['probability_malicious'])}")
        lines.extend(ood_lines(decision))
    if number(severity, 15):
        lines.append(f"Severity nguồn · {severity:g}/15")
    if quality in ("COMPLETE", "PARTIAL"):
        lines.append(f"Chất lượng quan sát · {quality}")
    if decision.get("threat_intelligence") == "UNKNOWN":
        lines.append("Threat Intelligence · UNKNOWN")
    lines.extend(["", "Dữ liệu thu thập"])
    if execution.isdecimal():
        lines.append(f"Execution n8n · {execution}")
    if decision.get("observed_sources"):
        lines.append(f"Nguồn quan sát · {sources(decision['observed_sources'])}")
    if observation.get("evidence_sources"):
        lines.append(f"Nguồn lưu · {sources(observation['evidence_sources'])}")
    lines.append(f"Tham chiếu nhật ký · {len(refs) if isinstance(refs, list) else 0}")
    start = iso_timestamp(observation.get("start_time"))
    end = iso_timestamp(observation.get("end_time"))
    if start != "chưa có" and end != "chưa có":
        lines.append(f"Cửa sổ UTC\n{start}\n{end}")
    if counters:
        lines.append("Tín hiệu thu được  " + " · ".join(counters))
    lines.extend(evidence_gap_lines(observation, quality))
    lines.extend(correlation_lines(decision))
    return lines


DETAIL_REASON = re.compile(
    r"(?:http-evidence|flow-evidence|flow|evidence-counts):[a-z0-9_=,]{1,96}"
)


def evidence_gap_lines(observation, quality):
    """C01: show which evidence check failed, not only that a mask is unknown."""
    if quality != "PARTIAL":
        return []
    reasons = observation.get("review_reasons") or []
    detail = sorted({r for r in reasons if isinstance(r, str) and DETAIL_REASON.fullmatch(r)})
    return ["Lý do thiếu bằng chứng · " + ", ".join(detail[:6])] if detail else []


def correlation_lines(decision):
    """C02: link consecutive windows only as proven by Control (same process + destination)."""
    correlation = decision.get("correlation")
    if not isinstance(correlation, dict):
        return []
    lines = []
    previous, group = correlation.get("previous_incident_id"), correlation.get("group_id")
    if (correlation.get("relation") == "same_process_and_destination"
            and all(isinstance(x, str) and INCIDENT.fullmatch(x) for x in (previous, group))):
        lines.append(f"Chuỗi sự cố · nối tiếp {previous} (cùng tiến trình, cùng đích)")
        lines.append(f"Nhóm sự cố · {group}")
    elif correlation.get("relation") == "same_destination_unverified_process":
        related = [
            x for x in correlation.get("unverified_related_incident_ids") or []
            if isinstance(x, str) and INCIDENT.fullmatch(x)
        ]
        if related:
            lines.append(
                "Có thể liên quan · " + ", ".join(related[:3])
                + " (cùng đích, chưa xác minh cùng tiến trình)"
            )
    operation = decision.get("duplicate_of_operation_id")
    if isinstance(operation, str) and OPERATION.fullmatch(operation):
        lines.append(f"Không tạo tác vụ trùng · đang chặn bởi {operation}")
    return lines


def log_lines(event, receipts):
    result = []
    if event.get("log_table") in ("audit", "receipts") and type(event.get("log_row_id")) is int:
        result.append(f"Mốc nguồn  {event['log_table']} #{event['log_row_id']}")
    for row in receipts:
        body = json.loads(row["body"])
        label = STATUSES.get(body.get("status"))
        if label:
            result.append(f"#{row['id']}  {iso_timestamp(body.get('observed_at'))}  {label}")
    return result or ["Chưa có biên nhận Executor cho tác vụ này."]


def buttons(anchor, *rows):
    return {
        "inline_keyboard": [
            [{"text": label, "callback_data": f"datn:{action}:{anchor}"} for label, action in row]
            for row in rows
        ]
    }


def evidence_layout(command, anchor, record, source, cfg):
    live_db = getattr(cfg, "log_source", {}).get(source.resolve())
    try:
        total, reached, entries = related_logs(live_db, record)
    except sqlite3.OperationalError:
        return "Nhật ký nguồn\nKho live.sqlite3 tạm thời không đọc được.", [], []
    if reached is None:
        return "Nhật ký nguồn\nChưa cấu hình live.sqlite3 cho kho hồ sơ này.", [], []
    coverage = f"Đối chiếu được {len(entries)}/{total} tham chiếu của sự cố."
    if reached < total:
        coverage += f" Đã tra {reached} tham chiếu Wazuh trong kho nguồn."
    if not entries:
        return f"Nhật ký nguồn\n{coverage}", [], []
    pages = (len(entries) + PAGE_SIZE - 1) // PAGE_SIZE
    if command == "openlog" or command.startswith("raw"):
        page = 0 if command == "openlog" else min(int(command[3:]), pages - 1)
        section = f"Nhật ký nguồn · {page + 1}/{pages}\n{coverage}"
        navigation = []
        if page:
            navigation.append(("Trang trước", f"raw{page - 1}"))
        if page + 1 < pages:
            navigation.append(("Trang tiếp", f"raw{page + 1}"))
        page_entries = entries[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]
        return section, page_entries, [navigation] if navigation else []
    section = f"Nhật ký nguồn\n{coverage}\n{summary(entries)}"
    return section, representative(entries), [[("Mở các dòng log", "openlog")]]


def route_options(event, record, decision, job, floor, ai_floor):
    risk = decision.get("risk")
    if (
        event.get("delivery_mode") == "EVIDENCE_REPLAY" or job
        or event["status"] != "REVIEW_REQUIRED" or not number(risk, 1) or risk < floor
        or decision.get("development_prediction") != 1
    ):
        return False, False
    end = iso_timestamp(record.get("incident", {}).get("end_time"))
    if end == "chưa có" or not -5 <= time.time() - datetime.fromisoformat(end).timestamp() <= 600:
        return False, False
    blockers = set(decision.get("reasons") or []) - {"lab_shadow"}
    ai = decision.get("family") == "c2" and risk >= ai_floor and not blockers
    return True, ai


def route_current(db, chat, case_id):
    return db.execute(
        "SELECT state,assignee,role,decided_at FROM routing WHERE chat=? AND incident=?",
        (chat, case_id),
    ).fetchone()


def request_archive(db, chat, anchor, reason):
    db.execute("INSERT OR IGNORE INTO archive_requests VALUES (?,?,?,0)", (chat, anchor, reason))


def deliver_archive(call, cfg, db, chat, anchor, reason, event, source):
    if reason == "HUMAN_COMPLETED":
        completion = route_current(db, chat, event["incident_id"])
        if not completion or completion[0] != reason:
            raise ValueError("missing confirmed manual response")
        event = {**event, "status": reason, "recorded_at_utc": completion[3]}
    where = (chat, anchor, reason)
    query = "WHERE chat=? AND anchor=? AND reason=?"
    exists = db.execute(f"SELECT 1 FROM archive_parts {query} LIMIT 1", where).fetchone()
    if not exists:
        record, decision, _, _, _ = read_case(source, event)
        routing = db.execute(
            "SELECT state,at FROM routing_audit WHERE chat=? AND incident=? ORDER BY rowid",
            (chat, event["incident_id"]),
        )
        live_db = getattr(cfg, "log_source", {}).get(source.resolve())
        parts = archive_payload(
            event, source, live_db, record, context(record, decision),
            [f"{at}  {label}" for label, at in routing],
            local_timestamp(event["recorded_at_utc"]),
        )
        with db:
            db.executemany(
                "INSERT OR IGNORE INTO archive_parts VALUES (?,?,?,?,?,?,?,NULL)",
                [(*where, index, *item) for index, item in enumerate(parts, 1)],
            )
    records = db.execute(
        f"SELECT part,filename,content,digest FROM archive_parts {query} "
        "AND message_id IS NULL ORDER BY part", where,
    ).fetchall()
    for part, filename, content, digest in records:
        result = call("sendDocument", {
            "chat_id": chat, "document": (filename, content), "protect_content": True,
            "caption": (
                f"Bằng chứng {event['incident_id']} · {local_timestamp(event['recorded_at_utc'])}"
                f"\nPhần {part} · SHA-256 {digest}"
            ),
            "reply_parameters": {"message_id": anchor, "allow_sending_without_reply": True},
        })
        message = result.get("message_id")
        if (
            type(message) is not int or message <= 0
            or result.get("chat", {}).get("id") != chat
            or not result.get("document", {}).get("file_id")
        ):
            raise TelegramError(0)
        with db:
            db.execute(f"UPDATE archive_parts SET message_id=? {query} AND part=?",
                       (message, *where, part))


def send_pending_archives(call, cfg, db):
    pending = db.execute(
        "SELECT chat,anchor,reason FROM archive_requests WHERE completed=0 ORDER BY rowid LIMIT 8"
    ).fetchall()
    for chat, anchor, reason in pending:
        if chat not in cfg.chat_id:
            continue
        resolved = lookup(cfg.stream, chat, anchor)
        if resolved is None:
            continue
        event, source = resolved
        deliver_archive(call, cfg, db, chat, anchor, reason, event, source)
        with db:
            db.execute(
                "UPDATE archive_requests SET completed=1 WHERE chat=? AND anchor=? AND reason=?",
                (chat, anchor, reason),
            )

    for queue, source in cfg.stream:
        for chat in cfg.chat_id:
            stream = (str(queue.resolve()), chat)
            cursor = db.execute(
                "SELECT last_message FROM archive_cursor WHERE queue=? AND chat=?", stream
            ).fetchone()
            with closing(open_source(queue)) as original:
                columns = {column[1] for column in original.execute("PRAGMA table_info(outbox)")}
                if "chat_id" not in columns:
                    continue
                rows = original.execute(
                    "SELECT message_id,payload FROM outbox WHERE chat_id=? AND message_id>? "
                    "AND json_extract(payload,'$.status') IN (?, ?, ?, ?) "
                    "ORDER BY message_id LIMIT 8",
                    (chat, cursor[0] if cursor else 0, *ARCHIVE_STATES),
                ).fetchall()
            for row in rows:
                anchor = row["message_id"]
                event = json.loads(row["payload"])
                deliver_archive(call, cfg, db, chat, anchor, "TERMINAL", event, source)
                with db:
                    db.execute(
                        "INSERT INTO archive_cursor VALUES (?,?,?) ON CONFLICT(queue,chat) "
                        "DO UPDATE SET last_message=excluded.last_message", (*stream, anchor),
                    )


def route_transition(db, chat, case_id, command, actor, roster, can_human, can_ai, anchor):
    with db:
        db.execute("BEGIN IMMEDIATE")
        prior = route_current(db, chat, case_id)
        if command == "confirm":
            if not prior or prior[0] != "HUMAN_ASSIGNED" or prior[1] != actor:
                return "Chỉ người trực đang được giao mới xác nhận được.", None
            state, assignee, role = "HUMAN_COMPLETED", prior[1], prior[2]
        elif prior:
            return "Ca đã được định tuyến. Mở Hồ sơ sự cố để xem trạng thái.", None
        elif command == "human" and can_human:
            menu = [[(ANALYSTS[key], key) for key in roster], [("Quay lại", "cancel")]]
            return "Chọn người trực nhận ca.", buttons(anchor, *menu)
        elif command == "ai" and can_ai:
            state, assignee, role = "AI_REQUESTED", None, None
        elif command in roster and can_human:
            state, assignee, role = "HUMAN_ASSIGNED", roster[command], command
        else:
            return "Ca hiện chưa đủ điều kiện, đã hết hạn hoặc đã có tác vụ.", None
        at = now()
        db.execute(
            "INSERT INTO routing VALUES (?,?,?,?,?,?) ON CONFLICT(chat,incident) DO UPDATE SET "
            "state=excluded.state,assignee=excluded.assignee,role=excluded.role,"
            "decided_at=excluded.decided_at", (chat, case_id, state, assignee, role, at),
        )
        db.execute(
            "INSERT INTO routing_audit VALUES (?,?,?,?,?,?)",
            (chat, case_id, state, actor, assignee, at),
        )
        if state == "HUMAN_COMPLETED":
            request_archive(db, chat, anchor, "HUMAN_COMPLETED")
    if state == "AI_REQUESTED":
        return "Đã ghi đề nghị chuyển cho AI. Chờ chính sách và biên nhận của SOC-AI.", None
    if state == "HUMAN_COMPLETED":
        return f"{ANALYSTS[role]} đã xác nhận hoàn thành phiên xử lý thủ công.", None
    return (
        f"Đã phê duyệt cho người trực: {ANALYSTS[role]}.",
        buttons(anchor, [("Xác nhận hoàn thành", "done")]),
    )


def show_log_page(call, db, chat, anchor, reply):
    view = db.execute(
        "SELECT message_id FROM log_views WHERE chat=? AND anchor=?", (chat, anchor)
    ).fetchone()
    if view:
        edit = {key: reply[key] for key in ("chat_id", "text", "parse_mode")}
        edit["message_id"] = view[0]
        edit["reply_markup"] = reply.get("reply_markup", {"inline_keyboard": []})
        try:
            call("editMessageText", edit)
        except TelegramError as error:
            if error.unchanged:
                return
            if not error.missing_message:
                raise
            with db:
                db.execute("DELETE FROM log_views WHERE chat=? AND anchor=?", (chat, anchor))
        else:
            return
    sent = call("sendMessage", reply)
    if type(sent.get("message_id")) is not int or sent.get("chat", {}).get("id") != chat:
        raise TelegramError(0)
    with db:
        db.execute("INSERT INTO log_views VALUES (?,?,?)", (chat, anchor, sent["message_id"]))


CONTROL_COMMANDS = {"approve", "confirm_approve", "reject", "unblock", "confirm_unblock"}


def _account_target(review):
    sids = review.get("account_target_sids") or []
    if len(sids) != 1:
        return None, ("Hồ sơ có nhiều SID đích, hãy duyệt bằng labctl approve-account "
                      "để chọn đúng SID.")
    return sids[0], None


def _approval_body(family, review):
    """Build the approval request; tapping confirm is the explicit risk acknowledgement."""
    if family == "c2":
        return dict(
            incident_id=review["incident_id"], target=review.get("target"),
            evidence_sha256=review["evidence_sha256"],
            accept_out_of_distribution_risk=bool(
                review.get("requires_out_of_distribution_acceptance")
                or review.get("requires_risk_acceptance")
            ),
        )
    sid, error = _account_target(review)
    if error:
        return error
    return dict(
        incident_id=review["incident_id"], target=sid,
        evidence_sha256=review["evidence_sha256"],
        accept_single_source_risk=bool(review.get("requires_risk_acceptance")),
        accept_out_of_distribution_risk=bool(review.get("requires_out_of_distribution_acceptance")),
    )


def _consent_lines(review):
    notes = []
    if review.get("requires_out_of_distribution_acceptance"):
        notes.append("Bạn xác nhận chấp nhận rủi ro: mô hình báo ca này nằm ngoài miền huấn luyện.")
    if review.get("requires_risk_acceptance"):
        notes.append("Bạn xác nhận chấp nhận điểm rủi ro dưới ngưỡng tự động.")
    return notes


def operator_control(cfg, event, decision, job, job_doc, command, anchor):
    """Real approve / reject / early-rollback through the scoped control client."""
    family = decision.get("family")
    control = getattr(cfg, "control", None)
    if command == "reject":
        return "Đã ghi từ chối phản ứng tự động; không cấp tác vụ nào.", None
    if control is None:
        return "Duyệt và hoàn tác trực tiếp chưa được bật trên bot này.", None
    route = "/v1/operator/review-c2" if family == "c2" else "/v1/operator/review-account"

    if command in ("approve", "confirm_approve"):
        try:
            review = control(route, {"incident_id": event["incident_id"]})
        except ControlError as error:
            return f"Không xem xét được hồ sơ: {error}", None
        blockers = review.get("approval_blockers") or []
        if blockers:
            return "Chưa đủ điều kiện duyệt: " + ", ".join(reason_text(b) for b in blockers), None
        body = _approval_body(family, review)
        if isinstance(body, str):
            return body, None
        target = body["target"]
        if command == "approve":
            kind = "chặn đích" if family == "c2" else "khóa tài khoản SID"
            lines = [f"Xác nhận duyệt {kind} {target}?",
                     f"Mã bằng chứng: {review['evidence_sha256'][:12]}", *_consent_lines(review)]
            return "\n".join(lines), buttons(
                anchor, [("Xác nhận duyệt", "confirm_approve")], [("Quay lại", "cancel")]
            )
        approve_route = "/v1/operator/approve-c2" if family == "c2" else "/v1/operator/approve-account"
        try:
            result = control(approve_route, body)
        except ControlError as error:
            if str(error).startswith("live:busy_retry"):
                # The service waited for its live evidence lock and created nothing.
                return ("Dịch vụ đang ghi hoặc đối chiếu bằng chứng nên chưa duyệt được. "
                        "Chưa tạo tác vụ nào; bấm Thử duyệt lại sau vài giây.\n"
                        f"Chi tiết: {error}"), buttons(
                    anchor, [("Thử duyệt lại", "confirm_approve")], [("Quay lại", "cancel")]
                )
            return f"Duyệt bị từ chối: {reason_text(error)}", None
        authority = AUTHORITY.get(result.get("authority"), result.get("authority"))
        return (f"Đã duyệt. Thẩm quyền {authority}, mã tác vụ "
                f"{result.get('operation_id')}. Chờ biên nhận của Executor."), None

    operation = event.get("operation_id") or (job_doc or {}).get("operation_id") or (
        job or {}).get("operation_id")
    if not operation:
        return "Chưa có tác vụ nào để hoàn tác cho sự cố này.", None
    if command == "unblock":
        return (f"Hoàn tác sớm tác vụ {operation}? Executor sẽ gỡ ngay và gửi biên nhận."), buttons(
            anchor, [("Xác nhận hoàn tác", "confirm_unblock")], [("Quay lại", "cancel")]
        )
    try:
        result = control("/v1/operator/rollback", {"operation_id": operation})
    except ControlError as error:
        return f"Hoàn tác bị từ chối: {error}", None
    outcome = {
        "cancelled_before_delivery": "Đã hủy tác vụ trước khi giao cho máy đích.",
        "early_rollback_requested": "Đã yêu cầu Executor hoàn tác ngay; chờ biên nhận ROLLED_BACK.",
        "already_terminal": "Tác vụ đã kết thúc trước đó, không cần hoàn tác.",
    }.get(result.get("rollback"), "Đã gửi yêu cầu hoàn tác.")
    return outcome, None


def handle(call, cfg, db, update):
    callback = update.get("callback_query")
    if not callback:
        return
    message = callback.get("message") or {}
    chat = message.get("chat", {}).get("id")
    actor = callback.get("from", {}).get("id")
    match = CALLBACK.fullmatch(callback.get("data") or "")
    acknowledge = {"callback_query_id": callback["id"]}
    if not match or chat not in cfg.chat_id or actor not in cfg.roster.values():
        call("answerCallbackQuery", {**acknowledge, "text": "Tài khoản chưa được phép tra cứu."})
        return
    command, anchor = match.groups()
    anchor = int(anchor) if anchor else message.get("message_id")
    resolved = lookup(cfg.stream, chat, anchor)
    if not resolved:
        call("answerCallbackQuery", {**acknowledge, "text": "Chưa đối chiếu được bản tin gốc."})
        return
    event, source = resolved
    record, decision, job, job_doc, receipts = read_case(source, event)
    can_human, can_ai = route_options(event, record, decision, job, cfg.review_floor, cfg.ai_floor)
    routing = route_current(db, chat, event["incident_id"])
    markup = None
    excerpts = []
    log_page = command == "openlog" or command.startswith("raw")
    rich_details = command in ("status", "incident", "logs", "cancel") or log_page
    if rich_details:
        status = STATUSES.get(event["status"], "Chưa xác định")
        action = ACTIONS.get(event.get("action") or job_doc.get("action"), "Chưa cấp tác vụ")
        lines = ["Diễn biến", f"Mốc thông báo · {status}", f"Cách xử lý · {action}"]
        if event.get("operation_id"):
            lines.append("Mã tác vụ  " + event["operation_id"])
        if event.get("authority") in AUTHORITY:
            lines.append("Thẩm quyền  " + AUTHORITY[event["authority"]])
        if job:
            lines.append("Trạng thái trong kho điều khiển  " + job["status"])
        if command in ("incident", "cancel", "logs"):
            lines.extend(context(record, decision))
        if command == "logs":
            lines.extend(["", "Nhật ký bộ điều khiển (UTC)", *log_lines(event, receipts)])
        controls = []
        if command in ("incident", "logs") or log_page:
            section, excerpts, controls = evidence_layout(command, anchor, record, source, cfg)
            lines.extend(["", section])
            controls.append([("Tệp bằng chứng TXT", "archive")])
        if routing:
            route_status = {
                "AI_REQUESTED": "Đã ghi đề nghị AI, chờ bộ điều khiển",
                "HUMAN_ASSIGNED": f"Đang xử lý thủ công · {ANALYSTS.get(routing[2], 'người trực')}",
                "HUMAN_COMPLETED": "Người trực đã xác nhận hoàn thành",
            }
            lines.append("Điều phối  " + route_status[routing[0]])
            if routing[0] == "HUMAN_ASSIGNED" and routing[1] == actor:
                controls.append([("Xác nhận hoàn thành", "done")])
        elif command in ("incident", "cancel") and can_human:
            routing_controls = [("Phê duyệt cho người trực", "human")]
            if can_ai:
                routing_controls.insert(0, ("Đề nghị AI xử lý", "ai"))
            controls.extend([[control] for control in routing_controls])
            if getattr(cfg, "control", None) is not None:
                controls.append([("Duyệt và cấp tác vụ", "approve")])
                controls.append([("Từ chối", "reject")])
        operation = event.get("operation_id") or (job_doc or {}).get("operation_id")
        active = job and job["status"] not in (
            "ROLLED_BACK", "EXPIRED_UNDELIVERED", "CANCELLED_UNDELIVERED", "NO_MUTATION", "FAILED",
        )
        if (command in ("incident", "cancel") and operation and active
                and getattr(cfg, "control", None) is not None):
            controls.append([("Gỡ chặn / hoàn tác sớm", "unblock")])
        if controls:
            markup = buttons(anchor, *controls)
        details = "\n".join(lines)
    elif command == "archive":
        reason = "TERMINAL" if event["status"] in ARCHIVE_STATES else "REQUESTED"
        saved = db.execute(
            "SELECT min(message_id) FROM archive_parts WHERE chat=? AND anchor=? AND reason=? "
            "HAVING count(*) > 0 AND count(*) = count(message_id)", (chat, anchor, reason),
        ).fetchone()
        if saved:
            call("answerCallbackQuery", {
                **acknowledge, "text": "Tệp TXT đã được lưu dưới bản tin gốc.",
            })
            return
        with db:
            request_archive(db, chat, anchor, reason)
        call("answerCallbackQuery", {**acknowledge, "text": "Bot sẽ gửi tệp TXT dưới bản tin gốc."})
        return
    elif command == "done":
        if routing and routing[0] == "HUMAN_ASSIGNED" and routing[1] == actor:
            details = "Xác nhận đã hoàn thành phần xử lý và ghi bằng chứng trong hồ sơ SOC?"
            markup = buttons(
                anchor, [("Hoàn thành phiên phản ứng", "confirm"), ("Quay lại", "cancel")]
            )
        else:
            details = "Chỉ người trực đang được giao mới xác nhận được."
    elif command in CONTROL_COMMANDS:
        details, markup = operator_control(
            cfg, event, decision, job, job_doc, command, anchor
        )
    else:
        details, markup = route_transition(
            db, chat, event["incident_id"], command, actor, cfg.roster, can_human, can_ai, anchor
        )
    try:
        call("answerCallbackQuery", acknowledge)
    except TelegramError as error:
        if error.code != 400:
            raise
    prefix = "PHÁT LẠI BẰNG CHỨNG" if event.get("delivery_mode") == "EVIDENCE_REPLAY" else "SOC-AI"
    title_time = local_timestamp(event["recorded_at_utc"])
    if not rich_details:
        title_time = local_timestamp(now())
    reply = {
        "chat_id": chat,
        "text": f"Điều phối sự cố · {title_time}\n{prefix} · {event['incident_id']}\n\n{details}",
        "reply_parameters": {"message_id": anchor, "allow_sending_without_reply": True},
        "protect_content": True,
    }
    if markup:
        reply["reply_markup"] = markup
    if rich_details:
        headings = {"Diễn biến", "Đánh giá", "Dữ liệu thu thập", "Nhật ký bộ điều khiển (UTC)"}
        lines = [
            f"<b>{escape(line)}</b>" if line in headings or line.startswith("Nhật ký nguồn")
            else escape(line) for line in details.splitlines()
        ]
        if excerpts:
            lines.extend(
                f"\n<b>{escape(EVENT_KINDS.get(kind, 'Sự kiện khác'))}</b>\n"
                f"<pre>{escape(line)}</pre>"
                for kind, line in excerpts
            )
        title = {
            "status": "Trạng thái sự cố", "incident": "Hồ sơ sự cố", "logs": "Nhật ký sự cố",
            "cancel": "Hồ sơ sự cố",
        }.get(command, "Nhật ký nguồn")
        header = (
            f"<b>{title} · {title_time}</b>\n"
            f"<code>{escape(event['incident_id'])}</code> · {prefix}\n\n"
        )
        reply["text"] = header + "\n".join(lines)
        reply["parse_mode"] = "HTML"
    if command in cfg.roster and details.startswith("Đã phê duyệt cho người trực:"):
        label = ANALYSTS[command]
        index = reply["text"].rindex(label)
        reply["entities"] = [{
            "type": "text_link",
            "offset": len(reply["text"][:index].encode("utf-16-le")) // 2,
            "length": len(label.encode("utf-16-le")) // 2,
            "url": f"tg://user?id={cfg.roster[command]}",
        }]
    if log_page:
        show_log_page(call, db, chat, anchor, reply)
    else:
        call("sendMessage", reply)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--chat-id", type=int, required=True, action="append")
    parser.add_argument("--kien-id", type=int, required=True)
    parser.add_argument("--thinh-id", type=int, required=True)
    parser.add_argument("--review-floor", type=float, default=0.60)
    parser.add_argument("--ai-floor", type=float, default=0.65)
    parser.add_argument("--stream", nargs=2, action="append", type=Path, required=True,
                        metavar=("OUTBOX", "CONTROL_DB"))
    parser.add_argument("--log-source", nargs=2, action="append", type=Path, default=[],
                        metavar=("CONTROL_DB", "LIVE_DB"))
    parser.add_argument("--control-url", help="Base URL of the lab control service for approvals")
    parser.add_argument("--control-ca", type=Path, help="CA certificate verifying the service TLS")
    parser.add_argument("--approver-token-file", type=Path,
                        help="File holding the scoped approver credential")
    cfg = parser.parse_args()
    if not 0 <= cfg.review_floor <= cfg.ai_floor <= 1:
        parser.error("review and AI floors must be ordered within 0..1")
    if min(cfg.kien_id, cfg.thinh_id) <= 0 or cfg.kien_id == cfg.thinh_id:
        parser.error("each analyst needs a unique positive Telegram user ID")
    if any(not path.is_file() for stream in cfg.stream for path in stream):
        parser.error("each stream needs an existing outbox and controller database")
    control_paths = {control.resolve() for _, control in cfg.stream}
    if any(control.resolve() not in control_paths or not live.is_file()
           for control, live in cfg.log_source):
        parser.error("each log source needs a configured control database and existing live DB")
    if cfg.state.resolve() in {path.resolve() for stream in cfg.stream + cfg.log_source
                               for path in stream}:
        parser.error("bot state must be distinct from the source databases")
    cfg.roster = {"kien": cfg.kien_id, "thinh": cfg.thinh_id}
    cfg.log_source = {control.resolve(): live for control, live in cfg.log_source}
    approver = None
    if cfg.approver_token_file:
        approver = cfg.approver_token_file.read_text(encoding="ascii").strip()
        if len(approver) < 32:
            parser.error("approver credential must be at least 32 characters")
        if not cfg.control_url or not cfg.control_ca or not cfg.control_ca.is_file():
            parser.error("approver token needs --control-url and an existing --control-ca")
    cfg.control = control_client(cfg.control_url, cfg.control_ca, approver)
    token = cfg.token_file.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"\d{7,16}:[A-Za-z0-9_-]{25,}", token):
        parser.error("invalid Telegram token format")
    os.umask(0o077)
    call = telegram(token)
    with closing(sqlite3.connect(cfg.state)) as db:
        db.executescript(SCHEMA)
        db.execute("INSERT OR IGNORE INTO poll_state VALUES (1,0)")
        db.commit()
        offset = db.execute("SELECT offset FROM poll_state WHERE id=1").fetchone()[0]
        while True:
            try:
                updates = call(
                    "getUpdates", {"allowed_updates": ["callback_query"], "timeout": 5,
                                   "offset": offset}
                )
                for update in updates:
                    try:
                        handle(call, cfg, db, update)
                    except TelegramError as error:
                        if error.code not in (400, 403):
                            raise
                        print(f"Telegram callback discarded after HTTP {error.code}", flush=True)
                    offset = max(offset, update["update_id"] + 1)
                    with db:
                        db.execute("UPDATE poll_state SET offset=? WHERE id=1", (offset,))
                send_pending_archives(call, cfg, db)
            except (TelegramError, sqlite3.OperationalError) as error:
                detail = f"HTTP {error.code}" if isinstance(error, TelegramError) else "SQLite busy"
                print(f"Callback retry after {detail}", flush=True)
                time.sleep(5)


if __name__ == "__main__":
    main()

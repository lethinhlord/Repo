"""Project native logs to the fields needed to identify the evidence in SOC."""

import json
import re
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime

from relay import open_source

EVENT_KINDS = {
    "4624": "Security · Đăng nhập thành công",
    "4625": "Security · Đăng nhập thất bại",
    "1": "Sysmon · Tạo tiến trình",
    "3": "Sysmon · Kết nối mạng",
    "22": "Sysmon · Truy vấn DNS",
    "http": "Suricata · HTTP",
    "flow": "Suricata · Flow",
    "alert": "Suricata · Cảnh báo",
}
REF_LIMIT = 1000
REFERENCE = re.compile(r"[-\w.]{1,150}", re.ASCII)


def decimal(value, digits=20):
    if type(value) is int and 0 <= value < 10**digits:
        return str(value)
    if isinstance(value, str) and re.fullmatch(rf"[0-9]{{1,{digits}}}", value):
        return value
    return None


def known_token(value, choices):
    return value if isinstance(value, str) and value in choices else None


def flow_identifier(value):
    # Some Wazuh decoders serialize an integral EVE flow ID with a decimal suffix.
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}\.0+", value):
        value = value.partition(".")[0]
    return decimal(value)


def short_log(raw, event_time):
    data = raw.get("data") or {}
    win = data.get("win") or {}
    system = win.get("system") or {}
    win_data = win.get("eventdata") or {}
    rule_id = decimal((raw.get("rule") or {}).get("id"))
    if system:
        kind = decimal(system.get("eventID")) or "Other"
        fields = {
            "EventID": decimal(system.get("eventID")),
            "EventRecordID": decimal(system.get("eventRecordID")),
            "LogonType": decimal(win_data.get("logonType"), 2),
            "SourcePort": decimal(win_data.get("sourcePort") or win_data.get("ipPort"), 5),
            "DestinationPort": decimal(win_data.get("destinationPort"), 5),
        }
    else:
        kind = known_token(data.get("event_type"), ("http", "flow", "alert")) or "Other"
        http = data.get("http") or {}
        sid = (data.get("alert") or {}).get("signature_id")
        fields = {
            "flow_id": flow_identifier(data.get("flow_id")),
            "src_port": decimal(data.get("src_port"), 5),
            "dest_port": decimal(data.get("dest_port"), 5),
            "method": known_token(http.get("http_method"), ("GET", "POST", "HEAD", "PUT",
                                  "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE")),
            "status": decimal(http.get("status"), 3),
            "signature_id": decimal(sid),
        }
    fields["WazuhRule"] = rule_id
    present = " | ".join(f"{key}={value}" for key, value in fields.items() if value is not None)
    stamp = datetime.fromtimestamp(event_time, UTC).isoformat(timespec="milliseconds")
    return kind, f"{stamp}\n{present or 'Không có trường nguồn nằm trong danh sách hiển thị'}"


def related_logs(raw_db, record, *, limit=REF_LIMIT):
    refs = record.get("incident", {}).get("raw_refs") or []
    alert_ids = list(dict.fromkeys(
        ref.removeprefix("wazuh-alert:") for ref in refs
        if isinstance(ref, str) and ref.startswith("wazuh-alert:")
        and REFERENCE.fullmatch(ref.removeprefix("wazuh-alert:"))
    ))
    entries = []
    if not raw_db:
        return len(refs), None, entries
    requested = len(alert_ids) if limit is None else min(len(alert_ids), limit)
    with closing(open_source(raw_db)) as db:
        db.execute("BEGIN")
        for start in range(0, requested, 100):
            keys = alert_ids[start:min(start + 100, requested)]
            placeholders = ",".join("?" for _ in keys)
            for row in db.execute(
                f"SELECT raw_json,event_at,received_at FROM raw_events "
                f"WHERE alert_id IN ({placeholders})", keys,
            ):
                at = row["event_at"] if row["event_at"] is not None else row["received_at"]
                kind, line = short_log(json.loads(row["raw_json"]), at)
                entries.append((at, kind, line))
    entries.sort()
    return len(refs), requested, [(kind, line) for _, kind, line in entries]


def summary(entries):
    counts = Counter(kind for kind, _ in entries)
    result = [f"{EVENT_KINDS.get(kind, 'Khác')} × {count}" for kind, count in counts.items()]
    return " · ".join(result)


def representative(entries):
    first = {}
    for kind, line in entries:
        first.setdefault(kind, line)
    priority = ("4625", "4624", "3", "http", "flow", "alert", "1", "22")
    return [(kind, first[kind]) for kind in priority if kind in first][:4]

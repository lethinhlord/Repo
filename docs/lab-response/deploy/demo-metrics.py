"""Read-only MTTD/MTTR timeline from the lab control store.

Opens control.sqlite3 read-only and reconstructs, per decided incident, the stage
timestamps the report measures only as a single total: first observed event, decision,
APPLIED and ROLLED_BACK. It prints detection latency (observation to decision),
response latency (decision to APPLIED) and exposure (APPLIED to ROLLED_BACK). It never
writes and never infers an effect the endpoint receipts do not prove.
"""

from __future__ import annotations

import argparse
import json
import math
import sqlite3
from datetime import datetime
from pathlib import Path


def _instant(value):
    """Return epoch seconds for an epoch number or a timezone-aware ISO 8601 string.

    The control store mixes both: the decision's decided_at and the endpoint receipts'
    observed_at are epoch numbers, while the incident's start_time/end_time come from
    the collector as ISO 8601 strings (e.g. 2026-12-17T08:15:00Z or +07:00). A naive
    ISO string is rejected, exactly as lab_runtime.service.instant() rejects it, so
    no local-time guess can silently shift MTTD by the UTC offset.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) else None
    text = str(value).strip()
    if not text:
        return None
    try:
        number = float(text)
    except ValueError:
        pass
    else:
        return number if math.isfinite(number) else None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    if parsed.utcoffset() is None:
        return None
    return parsed.timestamp()


def collect(db_path):
    uri = f"file:{Path(db_path).resolve()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        decisions = {}
        for row in connection.execute(
            "SELECT id, body, decision FROM incidents WHERE decision IS NOT NULL"
        ):
            incident = json.loads(row["body"]).get("incident", {})
            decision = json.loads(row["decision"])
            decisions[row["id"]] = {
                "incident_id": decision.get("incident_id") or row["id"],
                "family": decision.get("family"),
                "disposition": decision.get("disposition"),
                "operation_id": decision.get("operation_id"),
                "observed_at": _instant(incident.get("start_time"))
                or _instant(incident.get("end_time")),
                "decided_at": _instant(decision.get("decided_at")),
            }
        # Operator-approved actions (Telegram Duyệt, labctl approve/approve-c2) create
        # the job after the decision was stored, so the decision row keeps
        # operation_id=null. The job itself carries incident_id; use it as the link.
        jobs_by_incident = {}
        for row in connection.execute("SELECT id, body FROM jobs"):
            job = json.loads(row["body"])
            if job.get("incident_id"):
                jobs_by_incident.setdefault(job["incident_id"], []).append({
                    "operation_id": job.get("operation_id") or row["id"],
                    "authority": job.get("authority"),
                })
        receipts = {}
        for row in connection.execute("SELECT operation, body FROM receipts ORDER BY id"):
            body = json.loads(row["body"])
            status, observed = body.get("status"), _instant(body.get("observed_at"))
            if status and observed is not None:
                # Keep the first observation per status: a re-sent receipt must not
                # stretch MTTR or exposure.
                receipts.setdefault(row["operation"], {}).setdefault(status, observed)
    finally:
        connection.close()

    report = []
    for key, entry in decisions.items():
        candidates = jobs_by_incident.get(entry["incident_id"]) or jobs_by_incident.get(key, [])
        job = next(
            (c for c in candidates if entry["operation_id"] in (None, c["operation_id"])),
            None,
        )
        if entry["operation_id"] is None and job is not None:
            entry["operation_id"] = job["operation_id"]
        applied = receipts.get(entry["operation_id"], {}).get("APPLIED")
        rolled = receipts.get(entry["operation_id"], {}).get("ROLLED_BACK")
        detect = diff(entry["decided_at"], entry["observed_at"])
        respond = diff(applied, entry["decided_at"])
        exposure = diff(rolled, applied)
        report.append({
            **{k: entry[k] for k in ("incident_id", "family", "disposition", "operation_id")},
            "authority": job["authority"] if job else None,
            "mttd_seconds": detect,
            "mttr_seconds": respond,
            "exposure_seconds": exposure,
        })
    return report


def diff(later, earlier):
    if later is None or earlier is None:
        return None
    return round(later - earlier, 3)


# Display labels for the terminal summary only; --json keeps the stored codes unchanged.
DISPOSITION_LABELS = {
    "ASSISTED": "cần người duyệt", "LAB_AUTO_CANDIDATE": "đủ điều kiện AI tự động",
}
AUTHORITY_LABELS = {
    "AI_AUTO_LAB": "AI tự động phản ứng", "HUMAN_APPROVED": "người vận hành phê duyệt",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control-db", type=Path, required=True)
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args()
    report = collect(args.control_db)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    if not report:
        print("Chưa có quyết định nào trong kho điều khiển.")
        return
    for row in report:
        disposition = DISPOSITION_LABELS.get(row["disposition"], row["disposition"])
        print(f"Sự cố {row['incident_id']} ({row['family']}, {disposition})")
        if row["operation_id"]:
            authority = AUTHORITY_LABELS.get(row["authority"], row["authority"])
            print(f"  Tác vụ {row['operation_id']} ({authority or 'không rõ quyền'})")
        print(f"  MTTD quan sát→quyết định : {fmt(row['mttd_seconds'])}")
        print(f"  MTTR quyết định→APPLIED  : {fmt(row['mttr_seconds'])}")
        print(f"  Phơi nhiễm APPLIED→undo  : {fmt(row['exposure_seconds'])}")


def fmt(value):
    return "chưa đo được" if value is None else f"{value:.3f} s"


if __name__ == "__main__":
    main()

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
import sqlite3
from pathlib import Path


def _instant(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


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
        receipts = {}
        for row in connection.execute("SELECT operation, body FROM receipts"):
            body = json.loads(row["body"])
            status, observed = body.get("status"), _instant(body.get("observed_at"))
            if status and observed is not None:
                receipts.setdefault(row["operation"], {})[status] = observed
    finally:
        connection.close()

    report = []
    for entry in decisions.values():
        applied = receipts.get(entry["operation_id"], {}).get("APPLIED")
        rolled = receipts.get(entry["operation_id"], {}).get("ROLLED_BACK")
        detect = diff(entry["decided_at"], entry["observed_at"])
        respond = diff(applied, entry["decided_at"])
        exposure = diff(rolled, applied)
        report.append({
            **{k: entry[k] for k in ("incident_id", "family", "disposition", "operation_id")},
            "mttd_seconds": detect,
            "mttr_seconds": respond,
            "exposure_seconds": exposure,
        })
    return report


def diff(later, earlier):
    if later is None or earlier is None:
        return None
    return round(later - earlier, 3)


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
        print(f"Sự cố {row['incident_id']} ({row['family']}, {row['disposition']})")
        print(f"  MTTD quan sát→quyết định : {fmt(row['mttd_seconds'])}")
        print(f"  MTTR quyết định→APPLIED  : {fmt(row['mttr_seconds'])}")
        print(f"  Phơi nhiễm APPLIED→undo  : {fmt(row['exposure_seconds'])}")


def fmt(value):
    return "chưa đo được" if value is None else f"{value:.3f} s"


if __name__ == "__main__":
    main()

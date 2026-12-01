from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

from .common import HOME, MODEL_SHA, check_actor_spec, file_hash, instant, load, save, verify_engine


@contextmanager
def readonly(path):
    db = sqlite3.connect(Path(path).absolute().as_uri() + "?mode=ro", uri=True, timeout=15)
    db.row_factory = sqlite3.Row
    try:
        yield db
    finally:
        db.close()


def backup(source, destination):
    with readonly(source) as incoming, closing(sqlite3.connect(destination)) as outgoing:
        incoming.backup(outgoing)


@contextmanager
def snapshots(working):
    """Keep temporary evidence on failure; delete only after a compact case is durable."""
    copied = Path(tempfile.mkdtemp(dir=working))
    try:
        yield copied
    except BaseException:
        print("Preserved diagnostic database copies: " + str(copied), flush=True)
        raise


def paths(private):
    config = load(Path(private) / "service.json")
    root = Path(config["state_dir"])
    return (
        config,
        root / "control.sqlite3",
        root / "live/live.sqlite3",
        root / "live/feature-state.sqlite3",
    )


def context(private, protocol):
    config, control, live, features = paths(private)
    if (
        config["model_sha256"] != MODEL_SHA
        or file_hash(Path(private) / "sources.yaml") != protocol["source_config_sha256"]
        or config.get("probability_floor", 0.9) != protocol["probability_floor"]
        or config.get("risk_floor", 0.65) != protocol["risk_floor"]
    ):
        raise ValueError("enrolled model/source changed from protocol")
    if (
        config["endpoints"][0]["policy"] != protocol["policy"]
        or config["asset_bindings"] != protocol["asset_bindings"]
    ):
        raise ValueError("enrolled policy/asset changed from protocol")
    with readonly(control) as db:
        mode = db.execute("SELECT value FROM settings WHERE key='mode'").fetchone()[0]
        active = db.execute(
            "SELECT count(*) FROM jobs WHERE status NOT IN "
            "('ROLLED_BACK','NO_MUTATION','CANCELLED_UNDELIVERED','EXPIRED_UNDELIVERED')"
        ).fetchone()[0]
        heartbeat = db.execute(
            "SELECT at FROM heartbeats WHERE endpoint=?", (protocol["endpoint_id"],)
        ).fetchone()
        if db.execute(
            "SELECT 1 FROM audit WHERE event='DECISION' AND at>=? LIMIT 1",
            (instant(protocol["created_at"]),),
        ).fetchone():
            raise ValueError(
                "live model decisions occurred after registration; pause n8n before planning"
            )
    with readonly(live) as db:
        pending = db.execute("SELECT count(*) FROM raw_events WHERE status='PENDING'").fetchone()[0]
        raw = db.execute("SELECT value FROM metadata WHERE key='transport'").fetchone()
        mark = json.loads(raw[0]) if raw else None
    ready = bool(heartbeat and -5 <= time.time() - heartbeat[0] <= 60)
    if mode != "SHADOW" or active or not ready:
        raise ValueError("require SHADOW, no unsettled operations and a fresh endpoint heartbeat")
    if (
        pending
        or not mark
        or not mark["healthy"]
        or not mark["eof"]
        or not -5 <= time.time() - mark["observed_at"] <= 15
    ):
        raise ValueError("require zero pending raw and current healthy/fresh EOF transport")
    return {
        "endpoint_ready": ready,
        "mode": mode,
        "heartbeat_at": heartbeat[0],
        "transport": mark,
    }, (control, live, features)


def check_host(report, protocol):
    if report.get("version") != "host-eval-preflight-v1" or report.get("changes_made") is not False:
        raise ValueError("read-only Windows host preflight required")
    if report["hostname"].casefold() != protocol["hostname"].casefold():
        raise ValueError("Windows preflight hostname differs from enrollment")
    if report["script_sha256"] != file_hash(HOME / "Test-EvaluationHost.ps1"):
        raise ValueError("Windows preflight script version differs")
    if not -5 <= time.time() - instant(report["observed_at"]) <= 24 * 3600:
        raise ValueError("Windows preflight must be less than 24h old")
    if report["lockout_bad_count"] != 0 and report["lockout_bad_count"] < 10:
        raise ValueError("existing account lockout threshold cannot support the schedule")
    accounts = {row["name"]: row for row in report["accounts"]}
    if set(accounts) != {"datn_lab01", "datn_lab02", "datn_lab03"} or any(
        not row["enabled"] or row["locked"] or row["administrator"] for row in accounts.values()
    ):
        raise ValueError("require enabled, unlocked, non-admin disposable accounts")


def doctor(private, protocol, engine, workspace=Path("/evaluation-data")):
    from ml.context import load_baseline, verify_baseline_capture

    verify_engine(engine)
    host_files = sorted((Path(workspace) / "host-preflight").glob("*.json"))
    if not host_files:
        raise ValueError("import the read-only Windows host preflight before starting")
    check_host(load(host_files[-1]), protocol)
    info, dbs = context(private, protocol)
    baseline_path = Path(private) / "context-baseline.json"
    baseline = load_baseline(baseline_path)
    # Next bucket may be 390s away; its capture deadline is another 480s.
    if baseline is None or instant(baseline.valid_until.isoformat()) <= time.time() + 900:
        raise ValueError(
            "baseline must remain valid through a full case; renew using the existing runbook"
        )
    if (baseline.valid_until - baseline.captured_at).total_seconds() > protocol[
        "maximum_baseline_ttl_hours"
    ] * 3600:
        raise ValueError("do not extend baseline TTL for this assessment")
    capture = (
        baseline_path.parent / "context-captures" / (baseline.source_capture_sha256 + ".jsonl")
    )
    verify_baseline_capture(baseline, capture.read_bytes())
    asset = protocol["sources"]["windows_agent_name"].casefold()
    known = {
        row.account.casefold()
        for row in baseline.accounts
        if row.asset_id.casefold() == asset and protocol["peer_ip"] in row.known_sources
    }
    if not {"datn_lab01", "datn_lab02", "datn_lab03"} <= known:
        raise ValueError("enrollment must cover all three disposable accounts and the Kali source")
    if not any(
        row.asset_id.casefold() == asset
        and row.destination == protocol["peer_ip"]
        and row.port == 8081
        and any(name.casefold().endswith("curl.exe") for name in row.process_images)
        for row in baseline.destinations
    ):
        raise ValueError("enrollment must cover native curl to the approved HTTP peer")
    info["baseline_sha256"] = file_hash(baseline_path)
    info["state_bytes"] = sum(path.stat().st_size for path in dbs)
    info["host_preflight_sha256"] = file_hash(host_files[-1])
    return info


def wait_close(spec):
    while time.time() < spec["bucket_start"] + 380:
        remaining = spec["bucket_start"] + 380 - time.time()
        print(f"Waiting for native bucket/grace/EOF: {remaining:.0f}s", flush=True)
        time.sleep(min(30, remaining))


def capture_case(private, protocol, spec, actor_path, peer_log, workspace, engine):
    """Snapshot live/core, derive on copies only, export no predictions or credentials."""
    from lab_runtime.live import LiveAdapter

    from api.app.contracts import WazuhAlert
    from api.app.feature_state import FeatureStateStore
    from ml.telemetry import windows_fields

    verify_engine(engine)
    check_actor_spec(spec)
    original_baseline_sha = file_hash(Path(private) / "context-baseline.json")
    actor = load(actor_path)
    if actor.get("nonce", actor.get("run_nonce")) != spec["nonce"]:
        raise ValueError("actor receipt nonce differs from frozen case")
    if not actor.get("completed"):
        raise ValueError(
            "actor failed: preserve receipt and record a failed slot, never replace it"
        )
    if spec["profile"]["kind"] == "account":
        expected = [action.split(":") for action in spec["profile"]["actions"]]
        actual = [[row["user"], row["actual"]] for row in actor.get("requests", [])]
        if actual != expected:
            raise ValueError("actor actions differ from the preregistered account schedule")
    elif len(actor.get("requests", [])) != 8 or any(
        row["method"] != spec["profile"]["methods"][index]
        or row["request_body_bytes"] != spec["profile"]["uploads"][index]
        or row["http_status"] != "200"
        or row["exit_code"] != 0
        for index, row in enumerate(actor["requests"])
    ):
        raise ValueError("actor requests differ from the preregistered HTTP schedule")
    if not spec["not_before"] <= instant(actor["started_at"]) <= spec["must_start_by"]:
        raise ValueError("actor started outside its registered UTC bucket")
    if instant(actor["ended_at"]) >= spec["bucket_start"] + 240:
        raise ValueError("actor exceeded the clean activity interval")
    wait_close(spec)
    if time.time() > spec["bucket_start"] + 480:
        raise ValueError("capture deadline missed; preserve slot as failed, do not silently rerun")
    info, dbs = context(private, protocol)
    working = Path(workspace) / ".snapshot-work"
    working.mkdir(exist_ok=True)
    if shutil.disk_usage(working).free < sum(p.stat().st_size for p in dbs) * 2 + 512 * 1024**2:
        raise ValueError("insufficient free space for consistent SQLite backups")
    with snapshots(working) as copied:
        for source, name in zip(
            dbs, ("control.sqlite3", "live.sqlite3", "feature-state.sqlite3"), strict=True
        ):
            backup(source, copied / name)
        captured_at = time.time()
        adapter = LiveAdapter(copied, clock=lambda: captured_at)
        bucket = spec["bucket_start"]
        with adapter.connection() as db:
            raw_rows = [
                dict(row)
                for row in db.execute(
                    "SELECT * FROM raw_events WHERE (event_at>=? AND event_at<?) "
                    "OR (status='QUARANTINED' AND event_at IS NULL) "
                    "ORDER BY received_at,occurrence",
                    (bucket, bucket + 300),
                )
            ]
        candidates = set()
        for row in raw_rows:
            raw = json.loads(row["raw_json"])
            if not row["incident_id"]:
                continue
            if spec["profile"]["kind"] == "http":
                matched = spec["nonce"] in row["raw_json"]
            else:
                event, _, fields = windows_fields(raw)
                matched = (
                    event in {"4624", "4625"}
                    and fields.get("ipAddress") == protocol["peer_ip"]
                    and str(fields.get("targetUserName", "")).casefold()
                    in spec["profile"]["accounts"]
                )
            if matched:
                candidates.add(row["incident_id"])
        if len(candidates) > 1:
            raise ValueError(
                "ambiguous native incident attribution; preserve snapshot, do not pick by score"
            )
        record = None
        if candidates:
            found = adapter.finalize(incident_id=next(iter(candidates)))
            record = found[0] if found else None
        with adapter.features._connection() as db:
            core = [
                dict(row)
                for row in db.execute(
                    "SELECT * FROM wazuh_alerts WHERE event_timestamp>=? AND event_timestamp<? "
                    "AND window_minutes=5 AND feature_schema_version='features-v5-http-v1' "
                    "ORDER BY alert_id",
                    (bucket, bucket + 300),
                )
            ]
            identities = [
                dict(row)
                for row in FeatureStateStore._process_context(
                    db,
                    [WazuhAlert.model_validate_json(row["payload_json"]) for row in core],
                )
            ]
        existing = {row["alert_id"] for row in raw_rows}
        with adapter.connection() as db:
            for item in identities:
                if item["alert_id"] not in existing:
                    native = db.execute(
                        "SELECT * FROM raw_events WHERE alert_id=?", (item["alert_id"],)
                    ).fetchone()
                    if native is None:
                        raise ValueError("process identity has no preserved native raw proof")
                    raw_rows.append(dict(native))
                    existing.add(item["alert_id"])
        baseline_path = Path(private) / "context-baseline.json"
        baseline = load(baseline_path)
        baseline_capture = (
            Path(private) / "context-captures" / (baseline["source_capture_sha256"] + ".jsonl")
        ).read_bytes()
        peer = []
        if peer_log:
            peer = [
                json.loads(line)
                for line in Path(peer_log).read_text(encoding="utf-8-sig").splitlines()
                if line.strip()
            ]
            peer = [row for row in peer if row.get("run_nonce") == spec["nonce"]]
        if spec["profile"]["kind"] == "http" and (
            len(peer) != 8
            or sorted(int(r["sequence"]) for r in peer) != list(range(1, 9))
            or any(
                r["status"] != 200
                or r["source_ip"] != protocol["windows_ip"]
                or r["method"] != spec["profile"]["methods"][int(r["sequence"]) - 1]
                or r["received_bytes"] != spec["profile"]["uploads"][int(r["sequence"]) - 1]
                or r["sent_bytes"] != 512
                or not bucket <= instant(r["started_at"]) < bucket + 240
                for r in peer
            )
        ):
            raise ValueError(
                "actor HTTP requires eight independent peer access records; "
                "do not infer them from features"
            )
        case = {
            "version": "native-evaluation-case-v1",
            "slot": spec["slot"],
            "opaque_id": spec["opaque_id"],
            "bucket_start": bucket,
            "captured_at": captured_at,
            "native_context": info,
            "record": record,
            "raw": raw_rows,
            "core": core,
            "process_context": identities,
            "baseline": baseline,
            "baseline_capture_utf8": baseline_capture.decode("utf-8"),
            "actor": actor,
            "peer_requests": peer,
            "source_config": protocol["sources"],
            "capture_scope": "FULL_NATIVE_BUCKET_PLUS_RETAINED_PROCESS_IDENTITY",
            "model_executed": False,
            "labels_sent_to_inference": False,
        }
        # Backups are consistent individually but taken sequentially. Check their
        # common raw/core/process boundary before committing a terminal case or
        # later consuming the one-time TEST opening. This does not load a model.
        from .benchmark import replay

        replay(case)
    if file_hash(Path(private) / "context-baseline.json") != original_baseline_sha:
        raise ValueError("baseline changed while capturing")
    if file_hash(Path(private) / "sources.yaml") != protocol["source_config_sha256"]:
        raise ValueError("source changed while capturing")
    destination = Path(workspace) / "cases" / spec["slot"] / "case.json"
    save(destination, case)
    if copied.resolve().parent != working.resolve() or copied.is_symlink():
        raise ValueError("unsafe temporary cleanup path")
    shutil.rmtree(copied)
    return {
        "path": str(destination.relative_to(workspace)),
        "sha256": file_hash(destination),
        "bucket_start": bucket,
        "captured_at": captured_at,
        "observation_quality": record.get("quality_status") if record else "NO_INCIDENT",
        "native_raw_count": len(raw_rows),
        "model_executed": False,
    }

"""Fresh Archives adapter; preserve native evidence and the reviewed HTTP feature pipeline."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import threading
import time
import uuid
from collections import OrderedDict
from contextlib import contextmanager
from pathlib import Path

from api.app.contracts import WazuhAlert
from api.app.feature_state import FeatureStateConflictError, FeatureStateStore
from ml.context import load_baseline, verify_baseline_capture
from ml.feature_pipeline import _family
from ml.http_features import HTTP_SCHEMA_VERSION
from ml.http_pipeline import ROOT, _collection_config
from ml.telemetry import (
    event_time,
    process_guid,
    publication_time,
    suricata_payload,
    windows_fields,
)

from .wire import MAX_BODY, MAX_RECORDS, canonical
from .wire import sign_envelope as sign_envelope
from .wire import verify_envelope as verify_envelope


class LiveFeatureStateStore(FeatureStateStore):
    """Cache only pure aggregation; every core closure guard still executes.

    All native alerts and cross-window process context participate in the key.
    Raw arrival checks, retention, immutable closure hashes and source binding
    remain in FeatureStateStore.finalize_window, including targeted dispatch.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._batches = OrderedDict()
        self._batch_bytes = 0

    def _derive_batch(self, alerts, *, window_minutes, process_context):
        return super()._aggregate_alerts(
            alerts, window_minutes=window_minutes, process_context=process_context,
        )

    def _aggregate_alerts(self, alerts, *, window_minutes, process_context):
        self._check_source()
        key = hashlib.sha256(canonical([
            window_minutes,
            [alert.model_dump(mode="json") for alert in alerts],
            [alert.model_dump(mode="json") for alert in process_context],
        ])).hexdigest()
        if key in self._batches:
            response_type, payload = self._batches[key]
            self._batches.move_to_end(key)
            return response_type.model_validate_json(payload)
        result = self._derive_batch(
            alerts, window_minutes=window_minutes, process_context=process_context,
        )
        payload = result.model_dump_json()
        size = len(payload.encode())
        if size <= 1024 * 1024:
            self._batches[key] = (type(result), payload)
            self._batch_bytes += size
            while len(self._batches) > 64 or self._batch_bytes > 16 * 1024 * 1024:
                _, (_, removed) = self._batches.popitem(last=False)
                self._batch_bytes -= len(removed.encode())
        return result


class LiveAdapter:
    """Single-process thread-safe bridge to FeatureStateStore, never a dispatch authority.

    Mount the enrolled source config at config/supplemental-sources.yaml and set
    CONTEXT_BASELINE_PATH before creating this object. The core store fingerprints
    config, taxonomy and history bytes; changes require a new state directory.
    """

    def __init__(self, state_dir, *, clock=time.time):
        self.root = Path(state_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "live.sqlite3"
        self.clock = clock
        self.lock = threading.RLock()
        # Diagnostic only: which live operation currently holds ``lock`` and since when
        # (monotonic). Lets a refused approval name the owner instead of a bare "busy".
        self.lock_holder = None
        self.features = LiveFeatureStateStore(
            self.root / "feature-state.sqlite3", feature_profile=HTTP_SCHEMA_VERSION
        )
        config = _collection_config()
        self.windows_agent = config["windows_agent_name"]
        self.suricata_agent = config["suricata_agent_name"]
        self.agents = {config["windows_agent_name"], config["suricata_agent_name"]}
        baseline_name = os.getenv("CONTEXT_BASELINE_PATH") or config.get("context_baseline_path")
        self.baseline_verified = False
        self.baseline_error = "live:missing_enrollment_capture"
        if baseline_name:
            try:
                path = ROOT / baseline_name
                snapshot = load_baseline(path)
                if snapshot is not None:
                    capture = (
                        path.parent / "context-captures" / f"{snapshot.source_capture_sha256}.jsonl"
                    ).read_bytes()
                    captured = [json.loads(line) for line in capture.splitlines() if line.strip()]
                    native_unproven = any(
                        isinstance(raw, dict)
                        and isinstance(raw.get("agent"), dict)
                        and raw["agent"].get("name") == self.windows_agent
                        and windows_fields(raw)[0] in {"1", "3", "5", "22", "4624", "4625"}
                        and self._native_source(raw) is None
                        for raw in captured
                    )
                    if native_unproven:
                        self.baseline_error = "live:invalid_enrollment_native_provenance"
                    else:
                        verify_baseline_capture(
                            snapshot, capture, windows_agent_name=config["windows_agent_name"]
                        )
                        self.baseline_verified = True
                        self.baseline_error = None
            except (OSError, ValueError):
                self.baseline_error = "live:invalid_enrollment_capture"
        with self.connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS raw_events(
                    occurrence TEXT PRIMARY KEY,alert_id TEXT UNIQUE NOT NULL,
                    digest TEXT NOT NULL,raw_json TEXT NOT NULL,received_at REAL NOT NULL,
                    event_at REAL,status TEXT NOT NULL,error TEXT,incident_id TEXT,close_at REAL,
                    provisional_json TEXT);
                CREATE TABLE IF NOT EXISTS finalized(
                    incident_id TEXT PRIMARY KEY,result_json TEXT NOT NULL,
                    updated_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS delivery_outbox(
                    incident_id TEXT PRIMARY KEY,
                    revision TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS raw_events_close ON raw_events(status,close_at);
                CREATE INDEX IF NOT EXISTS raw_events_time ON raw_events(event_at);
                CREATE INDEX IF NOT EXISTS raw_events_finalize_cursor
                    ON raw_events(status,received_at,occurrence);
                CREATE INDEX IF NOT EXISTS raw_events_incident
                    ON raw_events(incident_id,status,received_at,occurrence);
                CREATE INDEX IF NOT EXISTS raw_events_received
                    ON raw_events(received_at,status);
                CREATE INDEX IF NOT EXISTS raw_events_status_time
                    ON raw_events(status,event_at);
                CREATE TABLE IF NOT EXISTS transport_gaps(
                    id INTEGER PRIMARY KEY,start REAL NOT NULL,end REAL,reason TEXT NOT NULL);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(raw_events)")}
            if "provisional_json" not in columns:
                db.execute("ALTER TABLE raw_events ADD COLUMN provisional_json TEXT")
            if "scope_reason" not in columns:
                db.execute("ALTER TABLE raw_events ADD COLUMN scope_reason TEXT")
            if "published_at" not in columns:
                db.execute("ALTER TABLE raw_events ADD COLUMN published_at REAL")
            if db.execute(
                "SELECT 1 FROM metadata WHERE key='published_at_v1'"
            ).fetchone() is None:
                # Backfill the source emission time for every receipt that predates
                # this column so the late-input guard reads the publication clock,
                # not the back-dated flow start. Timestamps only; no evidence byte,
                # closure or delivery revision changes.
                for row in db.execute(
                    "SELECT occurrence,raw_json,event_at FROM raw_events "
                    "WHERE published_at IS NULL"
                ).fetchall():
                    emitted = publication_time(json.loads(row["raw_json"]))
                    value = emitted.timestamp() if emitted is not None else row["event_at"]
                    db.execute(
                        "UPDATE raw_events SET published_at=? WHERE occurrence=?",
                        (value, row["occurrence"]),
                    )
                db.execute("INSERT INTO metadata VALUES ('published_at_v1','1')")
            db.execute("INSERT OR IGNORE INTO metadata VALUES ('activated_at',?)", (str(clock()),))
            migrated = db.execute(
                "SELECT value FROM metadata WHERE key='outbox_initialized'"
            ).fetchone()
            if migrated is None:
                for row in db.execute(
                    "SELECT incident_id,result_json FROM finalized"
                ):
                    revision = hashlib.sha256(row["result_json"].encode()).hexdigest()
                    db.execute(
                        "INSERT OR IGNORE INTO delivery_outbox VALUES (?,?)",
                        (row["incident_id"], revision),
                    )
                db.execute(
                    "INSERT INTO metadata VALUES ('outbox_initialized','1')"
                )
            self.activated_at = float(
                db.execute(
                    "SELECT value FROM metadata WHERE key='activated_at'",
                ).fetchone()[0]
            )
            if db.execute(
                "SELECT 1 FROM metadata WHERE key='feature_admission_v1'"
            ).fetchone() is None:
                # Reclassify scheduling only. Keep every native byte, old feature,
                # closure and delivery revision for audit; never delete evidence.
                for row in db.execute(
                    "SELECT occurrence,raw_json FROM raw_events "
                    "WHERE status IN ('PENDING','INGESTED')"
                ).fetchall():
                    raw = json.loads(row["raw_json"])
                    if not self._feature_input(raw):
                        db.execute(
                            "UPDATE raw_events SET status='IGNORED',"
                            "scope_reason='live:outside_feature_profile' WHERE occurrence=?",
                            (row["occurrence"],),
                        )
                    elif windows_fields(raw)[0] == "5" and self._native_source(raw) == "sysmon":
                        db.execute(
                            "UPDATE raw_events SET incident_id=NULL,close_at=NULL,"
                            "scope_reason='live:process_lifetime_context' WHERE occurrence=?",
                            (row["occurrence"],),
                        )
                db.execute("INSERT INTO metadata VALUES ('feature_admission_v1','1')")

    @staticmethod
    def _feature_input(raw):
        """Keep model inputs and uncertain native evidence; archive unrelated noise.

        Reuse the core classifier for normalized adapters so this admission step
        cannot silently remove a supported Account/C2 input. Event 5 is required
        process-lifetime context even though it has no standalone model family.
        """
        event_id, _, _ = windows_fields(raw)
        data = raw.get("data")
        if (
            event_id in {"1", "3", "5", "22", "4624", "4625"}
            or suricata_payload(raw) is not None
            or (
                isinstance(data, dict) and isinstance(data.get("win"), dict)
                and not event_id.isdecimal()
            )
        ):
            return True
        envelope = dict(raw, id="live-admission")
        envelope.setdefault("rule", {"id": "archive-raw", "level": 0})
        try:
            return _family(WazuhAlert.model_validate(envelope)) in {"account", "c2"}
        except (ValueError, TypeError):
            # Malformed evidence must go through quarantine, not disappear.
            return True

    @contextmanager
    def timed_lock(self, operation):
        started = time.monotonic()
        with self.lock:
            acquired = time.monotonic()
            previous = self.lock_holder
            self.lock_holder = {"operation": operation, "since": acquired}
            try:
                yield
            finally:
                self.lock_holder = previous
                finished = time.monotonic()
                wait = acquired - started
                hold = finished - acquired
                if wait >= 1 or hold >= 1:
                    print(json.dumps({
                        "status": "LIVE_LOCK_TIMING",
                        "operation": operation,
                        "wait_seconds": round(wait, 3),
                        "hold_seconds": round(hold, 3)
                    }), flush=True)

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def ingest(self, batch):
        if not isinstance(batch, dict) or set(batch) != {"stream_id", "records"}:
            raise ValueError("invalid live batch")
        try:
            stream = str(uuid.UUID(batch["stream_id"]))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("stream_id must be a UUID") from exc
        records = batch["records"]
        if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
            raise ValueError("live batch must contain 1..256 records")
        if len(canonical(batch)) > MAX_BODY:
            raise ValueError("live batch exceeds two megabytes")
        validated = []
        offsets = set()
        for record in records:
            if not isinstance(record, dict) or set(record) != {"offset", "raw"}:
                raise ValueError("invalid archive occurrence")
            offset, raw = record["offset"], record["raw"]
            if (
                type(offset) is not int
                or offset < 0
                or offset in offsets
                or not isinstance(raw, dict)
            ):
                raise ValueError("invalid or duplicate offset/raw")
            offsets.add(offset)
            native = canonical(raw)
            digest = hashlib.sha256(native).hexdigest()
            occurrence = f"{stream}:{offset}"
            # Same replay policy as collector archive-occurrence-v2: unique occurrence,
            # original native ID/rule kept intact in raw_json. Never keep colliding ID.
            identity = hashlib.sha256(occurrence.encode()).hexdigest()[:24]
            alert_id = f"archive-occurrence-v2-{identity}-{digest}"
            validated.append((occurrence, alert_id, digest, native.decode(), raw))
        now = self.clock()
        counts = {"accepted": 0, "duplicates": 0, "quarantined": 0, "ignored": 0}
        with self.timed_lock("ingest"):
            # Validate all collisions first, then commit raw evidence before deriving anything.
            with self.connection() as db:
                for occurrence, _, digest, _, _ in validated:
                    prior = db.execute(
                        "SELECT digest FROM raw_events WHERE occurrence=?", (occurrence,)
                    ).fetchone()
                    if prior is not None and prior[0] != digest:
                        raise ValueError("archive occurrence replay has conflicting payload")
                for occurrence, alert_id, digest, native, raw in validated:
                    if db.execute(
                        "SELECT 1 FROM raw_events WHERE occurrence=?", (occurrence,)
                    ).fetchone():
                        counts["duplicates"] += 1
                        continue
                    at = event_time(raw)
                    emitted = publication_time(raw)
                    reason = None
                    if at is None:
                        reason = "live:missing_native_timestamp"
                    elif at.timestamp() > now + 5 or at.timestamp() < now - 600:
                        reason = "live:event_outside_freshness_bound"
                    agent = raw.get("agent")
                    if not isinstance(agent, dict) or not isinstance(agent.get("name"), str):
                        reason = "live:missing_agent_identity"
                    agent_name = agent.get("name") if isinstance(agent, dict) else None
                    foreign = isinstance(agent_name, str) and agent_name not in self.agents
                    outside = (
                        isinstance(agent_name, str)
                        and agent_name in self.agents and not self._feature_input(raw)
                    )
                    ignored = foreign or outside
                    status = "IGNORED" if ignored else "QUARANTINED" if reason else "PENDING"
                    db.execute(
                        "INSERT INTO raw_events(occurrence,alert_id,digest,raw_json,received_at,"
                        "event_at,status,error,incident_id,close_at,scope_reason,published_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            occurrence,
                            alert_id,
                            digest,
                            native,
                            now,
                            at.timestamp() if at else None,
                            status,
                            None if ignored else reason,
                            None,
                            None,
                            "live:outside_feature_profile" if outside else None,
                            emitted.timestamp() if emitted is not None
                            else (at.timestamp() if at else None),
                        ),
                    )
                    if ignored:
                        counts["ignored"] += 1
                    elif reason:
                        counts["quarantined"] += 1
                    else:
                        counts["accepted"] += 1
            self._recover_pending(
                limit=8,
                deadline=time.monotonic() + 2,
            )
        return counts

    def transport(self, body):
        """Persist authenticated manager EOF proof and any break in continuous delivery."""
        required = {"stream_id", "started_at", "observed_at", "offset", "eof", "healthy"}
        if (
            not isinstance(body, dict)
            or not required <= set(body)
            or set(body) - required - {"reason"}
            or type(body["offset"]) is not int
            or body["offset"] < 0
            or type(body["healthy"]) is not bool
            or type(body["eof"]) is not bool
            or body.get("reason")
            not in {
                None,
                "ARCHIVES_ROTATED_OR_TRUNCATED",
                "INVALID_ARCHIVES_JSONL",
                "ARCHIVES_REVIEW_REQUIRED",
            }
        ):
            raise ValueError("invalid transport watermark")
        try:
            stream_id = str(uuid.UUID(body["stream_id"]))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("transport stream_id must be a UUID") from exc
        now = self.clock()
        started, observed = body["started_at"], body["observed_at"]
        if any(
            type(value) not in (int, float) or not math.isfinite(value)
            for value in (started, observed)
        ) or not (0 <= started <= observed and -5 <= now - observed <= 90):
            raise ValueError("invalid transport native clock")
        body = dict(body, stream_id=stream_id)
        with self.timed_lock("transport"), self.connection() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='transport'").fetchone()
            prior = json.loads(row[0]) if row else None
            if prior:
                if observed < prior["observed_at"]:
                    raise ValueError("transport watermark cannot move backwards")
                if stream_id == prior["stream_id"]:
                    if started != prior["started_at"] or body["offset"] < prior["offset"]:
                        raise ValueError("transport cursor or activation changed within its stream")
                elif started < prior["observed_at"]:
                    raise ValueError("new transport stream predates prior proof")
                if observed - prior["observed_at"] > 15:
                    self._open_transport_gap(
                        db,
                        prior["observed_at"] + 15,
                        "live:transport_heartbeat_gap",
                    )
                if stream_id != prior["stream_id"]:
                    self._open_transport_gap(
                        db,
                        prior["observed_at"],
                        "live:transport_stream_changed",
                    )
            if not body["healthy"]:
                self._open_transport_gap(
                    db,
                    prior["observed_at"] if prior else started,
                    "live:transport_unhealthy",
                )
            elif body["eof"] and -5 <= now - observed <= 15:
                db.execute(
                    "UPDATE transport_gaps SET end=? WHERE end IS NULL AND start<=?",
                    (observed, observed),
                )
            db.execute(
                "INSERT OR REPLACE INTO metadata VALUES ('transport',?)",
                (canonical(body).decode(),),
            )
            # Do not overwrite a genuine EOF observation with a later backlog
            # heartbeat. Store only a fresh, healthy, acknowledged EOF.
            if body["healthy"] and body["eof"] and -5 <= self.clock() - observed <= 15:
                db.execute(
                    "INSERT OR REPLACE INTO metadata VALUES ('transport_last_eof',?)",
                    (canonical(body).decode(),),
                )
        return {"accepted": True}

    @staticmethod
    def _open_transport_gap(db, start, reason):
        row = db.execute("SELECT id,start FROM transport_gaps WHERE end IS NULL").fetchone()
        if row:
            db.execute(
                "UPDATE transport_gaps SET start=min(start,?) WHERE id=?",
                (start, row["id"]),
            )
        else:
            db.execute("INSERT INTO transport_gaps(start,reason) VALUES (?,?)", (start, reason))

    def _transport_proof(self, bucket, close_at, now, *, stream_id, prior=None):
        with self.connection() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='transport'").fetchone()
            mark = json.loads(row[0]) if row else None
            if mark and now - mark["observed_at"] > 15:
                self._open_transport_gap(
                    db,
                    mark["observed_at"] + 15,
                    "live:transport_heartbeat_gap",
                )
            gap = db.execute(
                "SELECT 1 FROM transport_gaps WHERE start<? AND (end IS NULL OR end>?) LIMIT 1",
                (close_at, bucket),
            ).fetchone()
            # A recent EOF after close is a closure proof, not a dispatch
            # proof. Current transport must still be fresh and healthy, on
            # the same stream, with no intervening gap or new bucket input.
            if (
                prior is None and not gap and mark and mark["healthy"]
                and not mark["eof"] and mark["stream_id"] == stream_id
                and -5 <= now - mark["observed_at"] <= 15
            ):
                eof_row = db.execute(
                    "SELECT value FROM metadata WHERE key='transport_last_eof'"
                ).fetchone()
                eof_mark = json.loads(eof_row[0]) if eof_row else None
                if (
                    eof_mark and eof_mark["healthy"] and eof_mark["eof"]
                    and eof_mark["stream_id"] == stream_id
                    and eof_mark["started_at"] == mark["started_at"]
                    and eof_mark["started_at"] <= bucket
                    and close_at <= eof_mark["observed_at"] <= mark["observed_at"]
                    and -5 <= now - eof_mark["observed_at"] <= 15
                    and eof_mark["offset"] <= mark["offset"]
                ):
                    intervening_gap = db.execute(
                        "SELECT 1 FROM transport_gaps WHERE start<=? "
                        "AND (end IS NULL OR end>?) LIMIT 1",
                        (mark["observed_at"], bucket),
                    ).fetchone()
                    # Offsets identify acknowledged archive bytes, not event
                    # times. A bucket record at/after EOF was not covered by it.
                    # Never use a cached proof to hide late or foreign input.
                    later_input = db.execute(
                        "SELECT 1 FROM raw_events WHERE status!='IGNORED' "
                        "AND (event_at IS NULL OR (event_at>=? AND event_at<?)) "
                        "AND (substr(occurrence,1,37)!=? OR "
                        "CAST(substr(occurrence,38) AS INTEGER)>=?) LIMIT 1",
                        (bucket, bucket + 300, stream_id + ":", eof_mark["offset"]),
                    ).fetchone()
                    if not intervening_gap and not later_input:
                        mark = eof_mark
        reasons = ["live:transport_gap"] if gap else []
        if prior and "transport_proof" in prior:
            # Later transport health cannot rewrite the proof of an already closed bucket.
            return prior["transport_proof"], reasons
        ready = bool(
            mark
            and mark["healthy"]
            and mark["eof"]
            and mark["stream_id"] == stream_id
            and -5 <= now - mark["observed_at"] <= 15
            and mark["observed_at"] >= close_at
            and mark["started_at"] <= bucket
        )
        if not ready:
            reasons.append("live:transport_watermark_unproven")
        return mark, reasons

    def _recover_pending(self, *, limit=None, deadline=None):
        with self.connection() as db:
            query = (
                "SELECT * FROM raw_events WHERE status='PENDING' "
                "ORDER BY received_at,occurrence"
            )
            pending = db.execute(
                query + " LIMIT ?" if limit is not None else query,
                (limit,) if limit is not None else (),
            ).fetchall()
        for index, row in enumerate(pending):
            if index and deadline is not None and time.monotonic() >= deadline:
                break
            raw = json.loads(row["raw_json"])
            envelope = dict(raw, id=row["alert_id"])
            envelope.setdefault("rule", {"id": "archive-raw", "level": 0})
            try:
                event_id = windows_fields(raw)[0]
                data = raw.get("data")
                if (
                    isinstance(data, dict) and isinstance(data.get("win"), dict)
                    and not event_id.isdecimal()
                ):
                    raise ValueError("live:invalid_native_event_id")
                if windows_fields(raw)[0] in {"1", "5"} and self._native_source(raw) != "sysmon":
                    # Historical/core adapters intentionally accept provider-less process
                    # records. A live feed must not seed that cache without native proof.
                    raise ValueError("live:unproven_native_source")
                alert = WazuhAlert.model_validate(envelope)
                result = self.features.ingest(alert, window_minutes=5)
                bucket = math.floor(row["event_at"] / 300) * 300
                context_only = windows_fields(raw)[0] == "5"
                with self.connection() as db:
                    db.execute(
                        "UPDATE raw_events SET status='INGESTED',incident_id=?,close_at=?,"
                        "provisional_json=?,scope_reason=? "
                        "WHERE occurrence=?",
                        (
                            None if context_only else result.feature.incident.incident_id,
                            None if context_only else (
                                bucket + 300 + self.features.late_arrival_grace_seconds
                            ),
                            result.model_dump_json(),
                            "live:process_lifetime_context" if context_only else None,
                            row["occurrence"],
                        ),
                    )
            except (ValueError, RuntimeError) as exc:
                with self.connection() as db:
                    db.execute(
                        "UPDATE raw_events SET status='QUARANTINED',error=? WHERE occurrence=?",
                        (str(exc)[:1000], row["occurrence"]),
                    )

    @staticmethod
    def _publish_finalized(db, incident_id, record, now):
        payload = canonical(record).decode()
        previous = db.execute(
            "SELECT result_json FROM finalized WHERE incident_id=?",
            (incident_id,),
        ).fetchone()
        if previous is not None and previous[0] == payload:
            return
        revision = hashlib.sha256(payload.encode()).hexdigest()
        db.execute(
            "INSERT OR REPLACE INTO finalized VALUES (?,?,?)",
            (incident_id, payload, now),
        )
        db.execute(
            "INSERT OR REPLACE INTO delivery_outbox VALUES (?,?)",
            (incident_id, revision),
        )

    def acknowledge_finalized(self, record):
        key = record["incident"]["incident_id"]
        revision = hashlib.sha256(canonical(record)).hexdigest()
        with self.connection() as db:
            return db.execute(
                "DELETE FROM delivery_outbox WHERE incident_id=? AND revision=?",
                (key, revision),
            ).rowcount == 1

    def finalize(self, *, max_windows=None, max_returns=None, incident_id=None):
        """Reconcile native windows; SHADOW may paginate without dropping evidence.

        Both cursors live in SQLite metadata and survive restarts. They rotate;
        absence of a row after the cursor causes a wrap to the beginning.
        A targeted recheck never advances pagination cursors.
        """
        if max_windows is not None and (
            type(max_windows) is not int or not 1 <= max_windows <= 256
        ):
            raise ValueError("max_windows must be 1..256")
        if max_returns is not None and (
            type(max_returns) is not int or not 1 <= max_returns <= 256
        ):
            raise ValueError("max_returns must be 1..256")
        if (max_windows is None) != (max_returns is None):
            raise ValueError("both pagination limits must be provided together")
        if incident_id is not None and (max_windows is not None or max_returns is not None):
            raise ValueError("targeted reconciliation cannot paginate")
        target_id = incident_id
        started = time.monotonic()
        with self.timed_lock("finalize"):
            now = self.clock()
            if target_id is None:
                self._recover_pending(
                    limit=64 if max_windows is not None else None,
                    deadline=started + 2 if max_windows is not None else None,
                )
            # A durable raw receipt without derived features is not complete evidence.
            with self.connection() as db:
                if db.execute("SELECT 1 FROM raw_events WHERE status='PENDING' LIMIT 1").fetchone():
                    return []
            with self.connection() as db:
                oldest_close = (
                    now
                    - self.features.retention_seconds
                    + 300
                    + self.features.late_arrival_grace_seconds
                )
                where = (
                    "FROM raw_events r LEFT JOIN finalized f ON f.incident_id=r.incident_id "
                    "WHERE r.status='INGESTED' AND r.close_at<=? "
                    "AND (r.close_at>=? OR f.incident_id IS NULL) "
                    # Limit distinct incidents, never individual records from a
                    # dense incident. The incident index makes this anti-join bounded.
                    "AND NOT EXISTS (SELECT 1 FROM raw_events earlier "
                    "WHERE earlier.incident_id=r.incident_id AND earlier.status='INGESTED' "
                    "AND (earlier.received_at,earlier.occurrence)"
                    "<(r.received_at,r.occurrence)) "
                )
                if target_id is not None:
                    anchors = db.execute(
                        "SELECT r.* " + where + "AND r.incident_id=? "
                        "ORDER BY r.received_at,r.occurrence LIMIT 1",
                        (now, oldest_close, target_id),
                    ).fetchall()
                elif max_windows is None:
                    anchors = db.execute(
                        "SELECT r.* " + where + "ORDER BY r.received_at,r.occurrence",
                        (now, oldest_close),
                    ).fetchall()
                else:
                    # Keep independent progress for first closure and
                    # reconciliation. Alternate when both lanes have work.
                    lane_row = db.execute(
                        "SELECT value FROM metadata WHERE key='finalize_lane'"
                    ).fetchone()
                    preferred = (
                        "recheck" if lane_row and lane_row[0] == "new"
                        else "new"
                    )

                    def select_lane(lane):
                        key = (
                            "finalize_new_cursor" if lane == "new"
                            else "finalize_cursor"
                        )
                        prior = db.execute(
                            "SELECT value FROM metadata WHERE key=?", (key,)
                        ).fetchone()
                        cursor = json.loads(prior[0]) if prior else None
                        if cursor is not None and (
                            not isinstance(cursor, list) or len(cursor) != 2
                        ):
                            raise ValueError("invalid finalize cursor")

                        condition = (
                            "AND f.incident_id IS NULL " if lane == "new"
                            else "AND f.incident_id IS NOT NULL "
                        )

                        def page(after):
                            suffix = ""
                            args = [now, oldest_close]
                            if after is not None:
                                suffix = (
                                    "AND (r.received_at>? OR "
                                    "(r.received_at=? AND r.occurrence>?)) "
                                )
                                args.extend((after[0], after[0], after[1]))
                            args.append(max_windows)
                            return db.execute(
                                "SELECT r.* " + where + condition + suffix
                                + "ORDER BY r.received_at,r.occurrence LIMIT ?",
                                args,
                            ).fetchall()

                        rows = page(cursor)
                        if not rows and cursor is not None:
                            rows = page(None)
                        return key, rows

                    lane = preferred
                    cursor_key, anchors = select_lane(lane)
                    if not anchors:
                        lane = "recheck" if lane == "new" else "new"
                        cursor_key, anchors = select_lane(lane)
            done = set()
            attempted = []
            for anchor in anchors:
                # Bounded SHADOW ticks yield instead of monopolizing an n8n
                # request. Remember the *last attempted* row, never a skipped
                # row after this time budget.
                if max_windows is not None and time.monotonic() - started >= 2:
                    break
                attempted.append(anchor)
                incident_id = anchor["incident_id"]
                if incident_id in done:
                    continue
                done.add(incident_id)
                with self.connection() as db:
                    previous_row = db.execute(
                        "SELECT result_json FROM finalized WHERE incident_id=?",
                        (incident_id,),
                    ).fetchone()
                previous = json.loads(previous_row[0]) if previous_row else None
                bucket = math.floor(anchor["event_at"] / 300) * 300
                proof, transport_reasons = self._transport_proof(
                    bucket,
                    anchor["close_at"],
                    now,
                    stream_id=anchor["occurrence"].split(":", 1)[0],
                    prior=previous,
                )
                if (
                    previous is None
                    and "live:transport_watermark_unproven" in transport_reasons
                    and now < anchor["close_at"] + 30
                ):
                    continue
                try:
                    result = self.features.finalize_window(anchor["alert_id"], window_minutes=5)
                    record = result.feature.model_dump(mode="json")
                    computed_id = record["incident"]["incident_id"]
                    if target_id is not None and computed_id != target_id:
                        raise FeatureStateConflictError("targeted window identity changed")
                    incident_id = computed_id
                    self._decorate_record(record, anchor, result.snapshot_revision, now)
                    record["transport_proof"] = proof
                    if transport_reasons:
                        self._review(record, transport_reasons)
                    with self.connection() as db:
                        # The core checks raw digest on every finalize, including after late data.
                        old = db.execute(
                            "SELECT result_json FROM finalized WHERE incident_id=?", (incident_id,)
                        ).fetchone()
                        if old:
                            previous = json.loads(old[0])
                            record["finalized_at"] = previous["finalized_at"]
                            if "closure_error" in previous:
                                # A closure failure remains review-only; a later retry cannot
                                # silently restore dispatch eligibility for that same incident.
                                record = previous
                            elif previous["quality_status"] == "PARTIAL":
                                # Missing transport proof is an immutable review outcome.
                                self._review(record, previous["incident"]["review_reasons"])
                            if transport_reasons:
                                self._review(record, transport_reasons)
                        self._publish_finalized(db, incident_id, record, now)
                except (FeatureStateConflictError, ValueError, RuntimeError) as exc:
                    # Preserve an existing outcome, but revoke its eligibility on changed/late raw.
                    with self.connection() as db:
                        prior = db.execute(
                            "SELECT result_json FROM finalized WHERE incident_id=?", (incident_id,)
                        ).fetchone()
                        if prior:
                            record = json.loads(prior[0])
                        elif anchor["provisional_json"]:
                            provisional = json.loads(anchor["provisional_json"])
                            record = provisional["feature"]
                            self._decorate_record(
                                record,
                                anchor,
                                provisional["snapshot_revision"],
                                now,
                            )
                            record["transport_proof"] = proof
                        else:
                            # A legacy cache without a provisional snapshot retains raw error
                            # evidence, but cannot invent a replacement feature record.
                            record = None
                        if record is not None:
                            self._review(record, transport_reasons)
                            record["quality_status"] = "PARTIAL"
                            record["incident"]["observation_quality"] = "PARTIAL"
                            record["incident"]["review_reasons"] = sorted(
                                set(
                                    [
                                        *record["incident"]["review_reasons"],
                                        "live:closure_invalidated",
                                    ]
                                )
                            )
                            record.setdefault("closure_error", str(exc)[:1000])
                            self._publish_finalized(db, incident_id, record, now)
                        db.execute(
                            "UPDATE raw_events SET error=? WHERE incident_id=?",
                            (str(exc)[:1000], incident_id),
                        )
            with self.connection() as db:
                if target_id is not None:
                    row = db.execute(
                        "SELECT result_json FROM finalized WHERE incident_id=?", (target_id,)
                    ).fetchone()
                    return [json.loads(row[0])] if attempted and row else []
                if max_windows is None:
                    return [
                        json.loads(r[0])
                        for r in db.execute(
                            "SELECT result_json FROM finalized ORDER BY incident_id",
                        )
                    ]
                if attempted:
                    last = attempted[-1]
                    db.execute(
                        "INSERT OR REPLACE INTO metadata(key,value) VALUES (?,?)",
                        (cursor_key, json.dumps([
                            last["received_at"], last["occurrence"]
                        ])),
                    )
                    db.execute(
                        "INSERT OR REPLACE INTO metadata(key,value) VALUES ('finalize_lane',?)",
                        (lane,),
                    )
                # Deliver durable unacknowledged revisions only.
                results = {}
                page = db.execute(
                    "SELECT f.incident_id,f.result_json "
                    "FROM delivery_outbox o JOIN finalized f "
                    "ON f.incident_id=o.incident_id "
                    "ORDER BY o.rowid LIMIT ?",
                    (max_returns,),
                ).fetchall()
                for row in page:
                    results[row["incident_id"]] = json.loads(row["result_json"])
                return list(results.values())

    def dispatch_snapshot(self, incident_id, armed_at):
        """Recheck one candidate; caller holds live.lock until the control decision commits.

        A late input since ARM conservatively stops the authorization epoch, even
        if the background reconciliation cursor has not yet reached that window.
        Lateness is measured against each receipt's source emission time
        (``published_at``), not its model ``event_at``: a Suricata flow is
        attributed to its start but emitted only at flow end, so comparing its
        on-time arrival against the back-dated start would otherwise disarm the
        epoch for an input that was never actually late.
        """
        with self.timed_lock("dispatch_snapshot"):
            with self.connection() as db:
                if db.execute(
                    "SELECT 1 FROM raw_events WHERE received_at>=? AND status!='IGNORED' "
                    "AND (published_at IS NULL OR received_at > "
                    "CAST(published_at/300 AS INTEGER)*300+300+?) LIMIT 1",
                    (armed_at, self.features.late_arrival_grace_seconds),
                ).fetchone():
                    return None, "live:late_input_since_arm"
                if db.execute("SELECT 1 FROM raw_events WHERE status='PENDING' LIMIT 1").fetchone():
                    return None, "live:dispatch_pending_raw"
            t = self._transport_status()
            mark = t["latest"] or {}
            if not (
                self.baseline_verified
                and t["fresh"]
                and mark.get("healthy")
                and mark.get("eof")
            ):
                return None, "live:dispatch_proof_unavailable"
            rows = self.finalize(incident_id=incident_id)
            if len(rows) != 1 or rows[0]["incident"]["incident_id"] != incident_id:
                return None, "live:dispatch_window_unavailable"
            t = self._transport_status()
            mark = t["latest"] or {}
            if not (t["fresh"] and mark.get("healthy") and mark.get("eof")):
                return None, "live:dispatch_proof_unavailable"
            return rows[0], None

    @staticmethod
    def _review(record, reasons):
        if not reasons:
            return
        record["quality_status"] = "PARTIAL"
        record["incident"]["observation_quality"] = "PARTIAL"
        record["incident"]["review_reasons"] = sorted(
            set(
                [
                    *record["incident"]["review_reasons"],
                    *reasons,
                ]
            )
        )

    def _decorate_record(self, record, anchor, revision, now):
        """Attach live proof to both successful closes and first-close review records."""
        record["snapshot_revision"] = revision
        record["finalized_at"] = now
        record["live_transport"] = "FRESH_NATIVE_ARCHIVES"
        bucket = math.floor(anchor["event_at"] / 300) * 300
        reasons = []
        if bucket < self.activated_at:
            reasons.append("live:incomplete_start_bucket")
        with self.connection() as db:
            gap = db.execute(
                "SELECT 1 FROM raw_events WHERE status='QUARANTINED' "
                "AND (event_at IS NULL OR (event_at>=? AND event_at<?)) LIMIT 1",
                (bucket, bucket + 300),
            ).fetchone()
            rows = db.execute(
                "SELECT alert_id,raw_json FROM raw_events WHERE status='INGESTED' "
                "AND event_at>=? AND event_at<?",
                (bucket, bucket + 300),
            ).fetchall()
        if gap:
            reasons.append("live:quarantined_input_in_window")
        if not self.baseline_verified:
            reasons.append(self.baseline_error)
        if reasons:
            record["quality_status"] = "PARTIAL"
            record["incident"]["observation_quality"] = "PARTIAL"
            record["incident"]["review_reasons"] = sorted(
                set(
                    [
                        *record["incident"]["review_reasons"],
                        *reasons,
                    ]
                )
            )
        refs = {r.removeprefix("wazuh-alert:") for r in record["incident"]["raw_refs"]}
        members = [json.loads(row["raw_json"]) for row in rows if row["alert_id"] in refs]
        unproven_native = any(
            windows_fields(raw)[0] in {"1", "3", "5", "22", "4624", "4625"}
            and self._native_source(raw) is None
            for raw in members
        )
        if unproven_native:
            self._review(record, ["live:unproven_native_source"])
        sources = []
        if any(self._native_source(raw) == "windows_security" for raw in members):
            sources.append("windows_security")
        if any(
            self._native_source(raw) == "sysmon" and windows_fields(raw)[0] in {"3", "22"}
            for raw in members
        ):
            sources.append("sysmon")
        if "suricata-eve" in record["incident"]["evidence_sources"] and any(
            raw.get("agent", {}).get("name") == self.suricata_agent
            and suricata_payload(raw) is not None
            for raw in members
        ):
            sources.append("suricata")
        record["observed_sources"] = [] if unproven_native else sources
        # C02: native Sysmon process identities that made this window's network
        # observations. Control uses them to link consecutive windows of one
        # process; they never relax a gate or change any feature.
        record["network_process_guids"] = [] if unproven_native else sorted({
            guid
            for raw in members
            if self._native_source(raw) == "sysmon" and windows_fields(raw)[0] in {"3", "22"}
            and (guid := process_guid(windows_fields(raw)[2]))
        })
        sids = {
            str(windows_fields(a)[2].get("targetUserSid", ""))
            for a in members
            if self._native_source(a) == "windows_security" and not unproven_native
        }
        sids = {s for s in sids if re.fullmatch(r"S-1-5-21-\d+-\d+-\d+-\d+", s)}
        attribution = record["incident"].get("indicator_attribution")
        record["account_target_sids"] = sorted(sids)
        record["response_target"] = {
            "ip": attribution["destination"] if attribution and not unproven_native else None,
            "account_sid": next(iter(sids)) if len(sids) == 1 else None,
        }

    def _native_source(self, raw):
        event_id, system, _ = windows_fields(raw)
        if raw.get("agent", {}).get("name") != self.windows_agent:
            return None
        provider = str(system.get("providerName", "")).strip().casefold()
        channel = str(system.get("channel", "")).strip().casefold()
        if event_id in {"4624", "4625"} and (
            provider == "microsoft-windows-security-auditing" and channel == "security"
        ):
            return "windows_security"
        if event_id in {"1", "3", "5", "22"} and (
            provider == "microsoft-windows-sysmon"
            and channel == "microsoft-windows-sysmon/operational"
        ):
            return "sysmon"
        return None

    def status(self):
        with self.connection() as db:
            counts = {
                r[0]: r[1]
                for r in db.execute("SELECT status,count(*) FROM raw_events GROUP BY status")
            }
            errors = db.execute(
                "SELECT count(*) FROM raw_events WHERE error IS NOT NULL AND status!='IGNORED'"
            ).fetchone()[0]
            scope = dict(db.execute(
                "SELECT scope_reason,count(*) FROM raw_events WHERE scope_reason IS NOT NULL "
                "GROUP BY scope_reason"
            ))
            due = db.execute(
                "SELECT count(DISTINCT r.incident_id) FROM raw_events r "
                "LEFT JOIN finalized f ON f.incident_id=r.incident_id "
                "WHERE r.status='INGESTED' AND r.close_at<=? AND f.incident_id IS NULL",
                (self.clock(),),
            ).fetchone()[0]
        return {
            "activated_at": self.activated_at,
            "records": counts,
            "review_records": errors,
            "feature_admission": {"version": 1, "records": scope},
            "due_unfinalized_incidents": due,
            "source_fingerprint": self.features.source_fingerprint,
            "window_seconds": 300,
            "grace_seconds": self.features.late_arrival_grace_seconds,
            "baseline_verified": self.baseline_verified,
            "baseline_error": self.baseline_error,
            "transport": self._transport_status(),
        }

    def _transport_status(self):
        with self.connection() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='transport'").fetchone()
            mark = json.loads(row[0]) if row else None
            gaps = db.execute("SELECT count(*) FROM transport_gaps").fetchone()[0]
            eof_row = db.execute(
                "SELECT value FROM metadata WHERE key='transport_last_eof'"
            ).fetchone()
        return {
            "latest": mark,
            "last_eof": json.loads(eof_row[0]) if eof_row else None,
            "fresh": bool(mark and -5 <= self.clock() - mark["observed_at"] <= 15),
            "known_gaps": gaps,
        }

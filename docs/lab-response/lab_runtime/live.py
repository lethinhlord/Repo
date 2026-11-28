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
from contextlib import contextmanager
from pathlib import Path

from api.app.contracts import WazuhAlert
from api.app.feature_state import FeatureStateConflictError, FeatureStateStore
from ml.context import load_baseline, verify_baseline_capture
from ml.http_features import HTTP_SCHEMA_VERSION
from ml.http_pipeline import ROOT, _collection_config
from ml.telemetry import event_time, suricata_payload, windows_fields

from .wire import MAX_BODY, MAX_RECORDS, canonical
from .wire import sign_envelope as sign_envelope
from .wire import verify_envelope as verify_envelope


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
        self.features = FeatureStateStore(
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
                CREATE INDEX IF NOT EXISTS raw_events_close ON raw_events(status,close_at);
                CREATE INDEX IF NOT EXISTS raw_events_time ON raw_events(event_at);
                CREATE TABLE IF NOT EXISTS transport_gaps(
                    id INTEGER PRIMARY KEY,start REAL NOT NULL,end REAL,reason TEXT NOT NULL);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(raw_events)")}
            if "provisional_json" not in columns:
                db.execute("ALTER TABLE raw_events ADD COLUMN provisional_json TEXT")
            db.execute("INSERT OR IGNORE INTO metadata VALUES ('activated_at',?)", (str(clock()),))
            self.activated_at = float(
                db.execute(
                    "SELECT value FROM metadata WHERE key='activated_at'",
                ).fetchone()[0]
            )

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
        with self.lock:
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
                    reason = None
                    if at is None:
                        reason = "live:missing_native_timestamp"
                    elif at.timestamp() > now + 5 or at.timestamp() < now - 600:
                        reason = "live:event_outside_freshness_bound"
                    agent = raw.get("agent")
                    if not isinstance(agent, dict) or not isinstance(agent.get("name"), str):
                        reason = "live:missing_agent_identity"
                    ignored = isinstance(agent, dict) and agent.get("name") not in self.agents
                    status = "IGNORED" if ignored else "QUARANTINED" if reason else "PENDING"
                    db.execute(
                        "INSERT INTO raw_events(occurrence,alert_id,digest,raw_json,received_at,"
                        "event_at,status,error,incident_id,close_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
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
                        ),
                    )
                    if ignored:
                        counts["ignored"] += 1
                    elif reason:
                        counts["quarantined"] += 1
                    else:
                        counts["accepted"] += 1
            self._recover_pending()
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
        with self.lock, self.connection() as db:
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

    def _recover_pending(self):
        with self.connection() as db:
            pending = db.execute(
                "SELECT * FROM raw_events WHERE status='PENDING' ORDER BY received_at,occurrence"
            ).fetchall()
        for row in pending:
            raw = json.loads(row["raw_json"])
            envelope = dict(raw, id=row["alert_id"])
            envelope.setdefault("rule", {"id": "archive-raw", "level": 0})
            try:
                if windows_fields(raw)[0] in {"1", "5"} and self._native_source(raw) != "sysmon":
                    # Historical/core adapters intentionally accept provider-less process
                    # records. A live feed must not seed that cache without native proof.
                    raise ValueError("live:unproven_native_source")
                alert = WazuhAlert.model_validate(envelope)
                result = self.features.ingest(alert, window_minutes=5)
                bucket = math.floor(row["event_at"] / 300) * 300
                with self.connection() as db:
                    db.execute(
                        "UPDATE raw_events SET status='INGESTED',incident_id=?,close_at=?,"
                        "provisional_json=? "
                        "WHERE occurrence=?",
                        (
                            result.feature.incident.incident_id,
                            bucket + 300 + self.features.late_arrival_grace_seconds,
                            result.model_dump_json(),
                            row["occurrence"],
                        ),
                    )
            except (ValueError, RuntimeError) as exc:
                with self.connection() as db:
                    db.execute(
                        "UPDATE raw_events SET status='QUARANTINED',error=? WHERE occurrence=?",
                        (str(exc)[:1000], row["occurrence"]),
                    )

    def finalize(self):
        """Call periodically even without new alerts; return persisted complete/review outcomes."""
        now = self.clock()
        with self.lock:
            self._recover_pending()
            with self.connection() as db:
                # Reconcile retained windows, including late/quarantined input. The core's
                # raw-retention limit is not evidence that an archived close was invalid.
                # A never-closed old window is inspected once to persist a review outcome.
                oldest_close = (
                    now
                    - self.features.retention_seconds
                    + 300
                    + self.features.late_arrival_grace_seconds
                )
                anchors = db.execute(
                    "SELECT r.* FROM raw_events r LEFT JOIN finalized f "
                    "ON f.incident_id=r.incident_id WHERE r.status='INGESTED' "
                    "AND r.close_at<=? AND (r.close_at>=? OR f.incident_id IS NULL) "
                    "ORDER BY r.received_at,r.occurrence",
                    (now, oldest_close),
                ).fetchall()
            done = set()
            for anchor in anchors:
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
                    incident_id = record["incident"]["incident_id"]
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
                        db.execute(
                            "INSERT OR REPLACE INTO finalized VALUES (?,?,?)",
                            (incident_id, canonical(record).decode(), now),
                        )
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
                            db.execute(
                                "INSERT OR REPLACE INTO finalized VALUES (?,?,?)",
                                (incident_id, canonical(record).decode(), now),
                            )
                        db.execute(
                            "UPDATE raw_events SET error=? WHERE incident_id=?",
                            (str(exc)[:1000], incident_id),
                        )
            with self.connection() as db:
                return [
                    json.loads(r[0])
                    for r in db.execute(
                        "SELECT result_json FROM finalized ORDER BY incident_id",
                    )
                ]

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
                "SELECT count(*) FROM raw_events WHERE error IS NOT NULL"
            ).fetchone()[0]
        return {
            "activated_at": self.activated_at,
            "records": counts,
            "review_records": errors,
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
        return {
            "latest": mark,
            "fresh": bool(mark and -5 <= self.clock() - mark["observed_at"] <= 15),
            "known_gaps": gaps,
        }

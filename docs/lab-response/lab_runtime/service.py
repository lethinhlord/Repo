"""TLS lab control plane. No uploaded feature/replay route can dispatch actions."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import sqlite3
import ssl
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FLAGS = dict(automation_eligible=False, deployment_eligible=False)
ACCOUNT_APPROVAL_POLICY = "native-account-human-v1"
C2_APPROVAL_POLICY = "native-c2-human-v1"
HUMAN_APPROVAL_POLICIES = frozenset({ACCOUNT_APPROVAL_POLICY, C2_APPROVAL_POLICY})
# Reservations the model raises about its own confidence. A human operator may waive
# these for a specific reviewed incident with an explicit, audited acknowledgement,
# because the native evidence (proven SID/destination, two sources, freshness) still
# holds. Everything else stays a hard blocker that no consent can override.
OUT_OF_DISTRIBUTION_REASONS = frozenset({
    "model_probability_below_lab_floor",
    "outside_development_feature_support",
})
TERMINAL = {"ROLLED_BACK", "EXPIRED_UNDELIVERED", "CANCELLED_UNDELIVERED", "NO_MUTATION"}
RECEIPTS = {"PREPARED", "APPLIED", "ROLLED_BACK", "FAILED", "ROLLBACK_FAILED", "NO_MUTATION"}
# C02: consecutive fixed windows of one C2 behaviour are separate incidents by
# design (incident_id binds asset + 300 s bucket). Control links them only when
# native evidence proves the same Sysmon process GUID and the same destination.
CORRELATION_WINDOW_SECONDS = 300
CORRELATION_MAX_CHAIN = 24
SAME_PROCESS = "same_process_and_destination"
UNVERIFIED_PROCESS = "same_destination_unverified_process"
# A reviewed human approval waits this long for the live evidence lock, which ingest,
# transport and finalize hold for short bounded periods. It must stay well below the
# approver clients' HTTP timeouts (bot 30 s, labctl 90 s). Workflow ticks and executor
# polls keep their non-blocking attempt: they are retried on their own schedule.
APPROVAL_LIVE_LOCK_TIMEOUT = 10.0
BUSY_APPROVAL = "live:busy_retry_reviewed_approval"


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def instant(value):
    if type(value) in (int, float) and math.isfinite(value):
        return float(value)
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("timezone required")
    return parsed.timestamp()


def ipv4(value):
    result = ipaddress.IPv4Address(value)
    if not any(
        result in ipaddress.IPv4Network(network)
        for network in (
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        )
    ):
        raise ValueError("only private lab IPv4 targets are allowed")
    if int(result) & 255 in {0, 255}:
        raise ValueError("network/broadcast-like address is not a lab target")
    return str(result)


def validate_policy(policy):
    expected = {
        "endpoint_id",
        "hostname",
        "allowed_ips",
        "allowed_account_sids",
        "protected_ips",
        "protected_account_sids",
        "management",
        "ttl_seconds",
        "enabled_actions",
    }
    if not isinstance(policy, dict) or set(policy) != expected:
        raise ValueError("endpoint policy fields differ from Windows executor contract")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", policy["endpoint_id"]):
        raise ValueError("invalid endpoint_id")
    if not re.fullmatch(r"[A-Za-z0-9-]{1,63}", policy["hostname"]):
        raise ValueError("invalid hostname")
    if type(policy["ttl_seconds"]) is not int or not 60 <= policy["ttl_seconds"] <= 900:
        raise ValueError("TTL must be 60..900 seconds")
    if not set(policy["enabled_actions"]) <= {"block_ip", "disable_account", "quarantine"}:
        raise ValueError("unknown action")
    protected = {ipv4(x) for x in policy["protected_ips"]}
    management = policy["management"]
    if not management:
        raise ValueError("management channel required")
    for item in management:
        protected.add(ipv4(item["address"]))
        if (
            item["protocol"] not in {"TCP", "UDP"}
            or type(item["port"]) is not int
            or not (1 <= item["port"] <= 65535)
        ):
            raise ValueError("invalid management channel")
    if {ipv4(x) for x in policy["allowed_ips"]} & protected:
        raise ValueError("allowed IP overlaps protected/management IP")
    allowed = set(policy["allowed_account_sids"])
    if allowed & set(policy["protected_account_sids"]) or any(
        not re.fullmatch(r"S-1-5-21-\d+-\d+-\d+-\d+", x) or int(x.rsplit("-", 1)[-1]) < 1000
        for x in allowed
    ):
        raise ValueError("invalid/protected local SID")
    criticality = policy.get("asset_criticality", 0.5)
    if type(criticality) not in (int, float) or not 0 <= criticality <= 1:
        raise ValueError("invalid asset criticality")


def support_violations(row, eda, feature_order):
    """Conservative range check; development data cannot certify novel activity."""
    profile = eda["families"][row["family"]]["features"]
    violations = []
    for key in feature_order:
        value, bounds = row["features"][key], profile[key]
        low, high = bounds["minimum"], bounds["maximum"]
        if low is None or high is None or not low - 1e-6 <= value <= high + 1e-6:
            violations.append(key)
    return violations


class Control:
    def __init__(self, config, *, predictor, live):
        self.config, self.predictor, self.live = config, predictor, live
        self.lock = threading.RLock()
        # Separate from the control DB lock: reject overlapping workflow requests
        # instead of leaving multiple long-running finalize() calls queued.
        self.tick_gate = threading.Lock()
        self.approval_lock_timeout = APPROVAL_LIVE_LOCK_TIMEOUT
        self.policies, self.policy_hashes = {}, {}
        credentials = config["credentials"]
        keys = [credentials[x] for x in ("operator", "workflow", "ingest")]
        if credentials.get("approver") is not None:
            keys.append(credentials["approver"])
        keys.extend(credentials["executors"].values())
        if len(keys) != len(set(keys)) or any(not isinstance(k, str) or len(k) < 32 for k in keys):
            raise ValueError("use distinct random credentials of at least 32 characters")
        for endpoint in config["endpoints"]:
            policy = endpoint["policy"]
            validate_policy(policy)
            key = policy["endpoint_id"]
            if key in self.policies or digest(policy) != endpoint["policy_sha256"]:
                raise ValueError("duplicate or mismatched policy")
            self.policies[key], self.policy_hashes[key] = policy, endpoint["policy_sha256"]
        if set(self.policies) != set(credentials["executors"]):
            raise ValueError("endpoint credentials must match enrolled policies")
        if len({p["hostname"].casefold() for p in self.policies.values()}) != len(self.policies):
            raise ValueError("duplicate endpoint hostname cannot be uniquely attributed")
        bindings = config.get(
            "asset_bindings", {key: [policy["hostname"]] for key, policy in self.policies.items()}
        )
        if set(bindings) != set(self.policies):
            raise ValueError("asset bindings must identify every enrolled endpoint")
        self.asset_to_endpoint = {}
        for endpoint, names in bindings.items():
            if not isinstance(names, list) or not names:
                raise ValueError("each endpoint requires an explicit observed asset name")
            for name in names:
                if not isinstance(name, str) or not 1 <= len(name) <= 128 or name != name.strip():
                    raise ValueError("invalid observed asset name")
                if name.casefold() in self.asset_to_endpoint:
                    raise ValueError("duplicate observed asset binding")
                self.asset_to_endpoint[name.casefold()] = endpoint
        for key in ("probability_floor", "risk_floor"):
            value = config.get(key, 0.9 if key == "probability_floor" else 0.65)
            if type(value) not in (int, float) or not 0 <= value <= 1:
                raise ValueError(f"invalid {key}")
        root = Path(config["state_dir"])
        root.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(root / "control.sqlite3", check_same_thread=False, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS heartbeats (endpoint TEXT PRIMARY KEY, at REAL, body TEXT);
            CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, hash TEXT, body TEXT,
                decision TEXT, processed INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, endpoint TEXT, action TEXT,
                target TEXT, status TEXT, expires REAL, body TEXT);
            CREATE TABLE IF NOT EXISTS receipts (id INTEGER PRIMARY KEY, operation TEXT,
                at REAL, hash TEXT UNIQUE, body TEXT);
            CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, at REAL,
                event TEXT, body TEXT);
            CREATE INDEX IF NOT EXISTS incidents_pending
                ON incidents(processed,id);
            CREATE INDEX IF NOT EXISTS jobs_endpoint_status_expiry
                ON jobs(endpoint,status,expires);
            CREATE INDEX IF NOT EXISTS receipts_operation
                ON receipts(operation,id);
            CREATE UNIQUE INDEX IF NOT EXISTS incident_intent
                ON jobs(json_extract(body,'$.incident_id'))
                WHERE json_extract(body,'$.incident_id') IS NOT NULL;
        """)
        # Never reuse durable state after a silent policy, source or model replacement.
        # The optional Telegram approver credential is excluded: it carries no policy,
        # source or model content, so enabling, rotating or removing it must not orphan
        # the existing state (the binding stays identical to a config without it).
        bound = {
            key: value
            for key, value in config.items()
            if key
            not in {"mode", "bind", "port", "tls_cert", "tls_key", "internal_port", "state_dir"}
        }
        bound["credentials"] = {
            key: value for key, value in credentials.items() if key != "approver"
        }
        policy_binding = digest(bound)
        with self.db:
            prior = self.db.execute("SELECT value FROM settings WHERE key='binding'").fetchone()
            if prior and prior["value"] != policy_binding:
                raise ValueError(
                    "policy/model configuration changed; preserve state and use new state_dir"
                )
            self.db.execute(
                "INSERT OR IGNORE INTO settings VALUES (?,?)", ("binding", policy_binding)
            )
            mode = config.get("mode", "SHADOW")
            if mode not in {"SHADOW", "LAB_AUTHORIZED"}:
                raise ValueError("invalid lab mode")
            # Even a configured LAB_AUTHORIZED install must explicitly arm after native canary.
            self.db.execute("INSERT OR IGNORE INTO settings VALUES (?,?)", ("mode", "SHADOW"))
        self.last_error = None

    def authenticate(self, token):
        credentials = self.config["credentials"]
        for role in ("operator", "workflow", "ingest"):
            if hmac.compare_digest(token, credentials[role]):
                return role, None
        # Optional scoped credential for the Telegram relay/bot. It may only review and
        # approve already-decided incidents and request early rollback; it can never arm,
        # disarm, dispatch a functional test or read the full control export.
        approver = credentials.get("approver")
        if approver is not None and hmac.compare_digest(token, approver):
            return "approver", None
        for endpoint, key in credentials["executors"].items():
            if hmac.compare_digest(token, key):
                return "executor", endpoint
        raise PermissionError("invalid credential")

    def audit(self, event, value):
        self.db.execute(
            "INSERT INTO audit(at,event,body) VALUES (?,?,?)",
            (time.time(), event, canonical(value).decode()),
        )

    def mode(self):
        return self.db.execute("SELECT value FROM settings WHERE key='mode'").fetchone()["value"]

    def endpoint_ready(self, endpoint):
        row = self.db.execute("SELECT at FROM heartbeats WHERE endpoint=?", (endpoint,)).fetchone()
        return bool(row and time.time() - row["at"] <= 60)

    def arm(self):
        with self.lock, self.db:
            if not self.policies or not all(self.endpoint_ready(key) for key in self.policies):
                raise ValueError("fresh endpoint SYSTEM canary heartbeat required before arming")
            if self.mode() != "LAB_AUTHORIZED":
                self.db.execute(
                    "INSERT OR REPLACE INTO settings VALUES ('armed_at',?)", (str(time.time()),)
                )
            self.db.execute("UPDATE settings SET value='LAB_AUTHORIZED' WHERE key='mode'")
            self.audit("ARM", {"mode": "LAB_AUTHORIZED"})
            return {"mode": self.mode(), **FLAGS}

    def disarm(self):
        with self.lock, self.db:
            self.db.execute("UPDATE settings SET value='SHADOW' WHERE key='mode'")
            self._cancel_undelivered_auto()
            self.audit("DISARM", {"rollback": "local TTL remains armed"})
            return {"mode": self.mode(), **FLAGS}

    def _cancel_undelivered_auto(self, incident_id=None):
        query = (
            "UPDATE jobs SET status='CANCELLED_UNDELIVERED' WHERE status='QUEUED' "
            "AND json_extract(body,'$.authority')='AI_AUTO_LAB'"
        )
        parameters = ()
        if incident_id is not None:
            query += " AND json_extract(body,'$.incident_id')=?"
            parameters = (incident_id,)
        self.db.execute(query, parameters)

    def accept_incident(self, record):
        incident = record["incident"]
        key = incident["incident_id"]
        payload_hash = digest(record)
        with self.lock, self.db:
            prior = self.db.execute("SELECT hash FROM incidents WHERE id=?", (key,)).fetchone()
            if prior and prior["hash"] != payload_hash:
                # A late native event may revoke an already finalized close.
                # Preserve both observations in the audit; never keep delivering
                # a queued decision based on superseded COMPLETE evidence.
                if self._automation_relied_on(key):
                    # Automated authority used the superseded evidence: stop the
                    # whole authorization epoch, exactly as before.
                    self.db.execute("UPDATE settings SET value='SHADOW' WHERE key='mode'")
                    self._cancel_undelivered_auto()
                    self.last_error = "late_or_conflicting_closure_disarmed_lab"
                else:
                    # Only a human-review (ASSISTED) or not yet evaluated incident
                    # changed. Revoke that incident and its undelivered jobs; a late
                    # Suricata flow in an unrelated window must not disarm ARM.
                    self._cancel_undelivered_auto(key)
                    self.last_error = "late_or_conflicting_closure_revoked_incident"
                revoked = json.loads(canonical(record))
                self.db.execute(
                    "UPDATE jobs SET status='CANCELLED_UNDELIVERED' WHERE status='QUEUED' "
                    "AND json_extract(body,'$.authority')='HUMAN_APPROVED' "
                    "AND json_extract(body,'$.incident_id')=?", (key,),
                )
                revoked["incident"]["observation_quality"] = "PARTIAL"
                revoked["incident"]["review_reasons"] = sorted(
                    set(
                        [
                            *revoked["incident"].get("review_reasons", []),
                            "live:conflicting_closure",
                        ]
                    )
                )
                decision = dict(
                    incident_id=key,
                    disposition="REVOKED_REQUIRES_REVIEW",
                    reasons=revoked["incident"]["review_reasons"],
                    **FLAGS,
                )
                self.audit("CLOSURE_REVOKED", {"previous_hash": prior["hash"], "record": record})
                self.db.execute(
                    "UPDATE incidents SET hash=?,body=?,decision=?,processed=1 WHERE id=?",
                    (payload_hash, canonical(revoked).decode(), canonical(decision).decode(), key),
                )
                return False
            self.db.execute(
                "INSERT OR IGNORE INTO incidents(id,hash,body) VALUES (?,?,?)",
                (key, payload_hash, canonical(record).decode()),
            )

    def _automation_relied_on(self, key):
        """True when an AI_AUTO_LAB decision or job was based on this incident."""
        row = self.db.execute("SELECT decision FROM incidents WHERE id=?", (key,)).fetchone()
        if row and row["decision"] and (
            json.loads(row["decision"]).get("disposition") == "LAB_AUTO_CANDIDATE"
        ):
            return True
        return self.db.execute(
            "SELECT 1 FROM jobs WHERE json_extract(body,'$.incident_id')=? "
            "AND json_extract(body,'$.authority')='AI_AUTO_LAB' LIMIT 1",
            (key,),
        ).fetchone() is not None

    def _new_job(self, endpoint, action, target, authority, *, incident_id=None, approval=None):
        policy = self.policies.get(endpoint)
        if not policy or action not in policy["enabled_actions"]:
            raise ValueError("endpoint/action not enrolled")
        if not self.endpoint_ready(endpoint):
            raise ValueError("fresh endpoint canary heartbeat required")
        if action == "block_ip":
            target = ipv4(target)
            if target not in policy["allowed_ips"] or target in policy["protected_ips"]:
                raise ValueError("IP target not enrolled")
        elif action == "disable_account":
            if (
                target not in policy["allowed_account_sids"]
                or target in policy["protected_account_sids"]
            ):
                raise ValueError("SID target not enrolled")
        elif target != endpoint:
            raise ValueError("quarantine target must equal endpoint_id")
        # Expiry is not proof of rollback. Hold a lease until explicit ROLLED_BACK.
        self.db.execute(
            "UPDATE jobs SET status='EXPIRED_UNDELIVERED' WHERE status='QUEUED' AND expires<=?",
            (time.time(),),
        )
        active = self.db.execute(
            "SELECT id FROM jobs WHERE endpoint=? "
            "AND status NOT IN ('ROLLED_BACK','EXPIRED_UNDELIVERED',"
            "'CANCELLED_UNDELIVERED','NO_MUTATION') "
            "AND (action='quarantine' OR ?='quarantine' OR (action=? AND target=?))",
            (endpoint, action, action, target),
        ).fetchone()
        if active:
            raise ValueError("target lease requires confirmed rollback of the prior operation")
        now = int(time.time())
        job = dict(
            operation_id=str(uuid.uuid4()),
            endpoint_id=endpoint,
            action=action,
            target=target,
            created_at=now,
            expires_at=now + policy["ttl_seconds"],
            policy_sha256=self.policy_hashes[endpoint],
            authority=authority,
            incident_id=incident_id,
            requested_at=time.time(),
            **FLAGS,
        )
        if approval is not None:
            job["approval"] = approval
        self.db.execute(
            "INSERT INTO jobs VALUES (?,?,?,?,?,?,?)",
            (
                job["operation_id"],
                endpoint,
                action,
                target,
                "QUEUED",
                job["expires_at"],
                canonical(job).decode(),
            ),
        )
        self.audit("JOB_CREATED", job)
        return job

    def functional_job(self, body):
        if body.get("purpose") != "FUNCTIONAL_TEST":
            raise ValueError("operator test purpose must be FUNCTIONAL_TEST")
        with self.lock, self.db:
            return self._new_job(
                body["endpoint_id"], body["action"], body["target"], "FUNCTIONAL_TEST"
            )

    def _account_record(self, key):
        row = self.db.execute(
            "SELECT body,decision,processed FROM incidents WHERE id=?", (key,)
        ).fetchone()
        if not row or not row["processed"] or not row["decision"]:
            raise ValueError("account incident requires a completed workflow decision")
        record, prior = json.loads(row["body"]), json.loads(row["decision"])
        if (record["incident"]["family_hint"] != "account"
                or prior.get("disposition") != "ASSISTED" or not prior.get("n8n_execution_id")):
            raise ValueError("incident has no active assisted account decision")
        return record, prior["n8n_execution_id"]

    def _account_review(self, record, execution_id):
        decision = self._evaluate(record)
        reasons = set(decision["reasons"])
        sources = decision["observed_sources"]
        permitted = {"account_requires_operator_approval"} | OUT_OF_DISTRIBUTION_REASONS
        if record.get("observed_sources") == ["windows_security"]:
            permitted.update({"fewer_than_two_observed_sources", "risk_below_lab_floor"})
        blockers = reasons - permitted
        if "windows_security" not in sources:
            blockers.add("missing_native_windows_security")
        incident = record["incident"]
        blockers.update(incident.get("review_reasons", []))
        if record.get("closure_error") or record.get("quality_status") != "COMPLETE":
            blockers.add("incomplete_evidence")
        return dict(
            **decision, approval_policy=ACCOUNT_APPROVAL_POLICY,
            evidence_sha256=digest(record), snapshot_revision=record.get("snapshot_revision"),
            account_target_sids=record.get("account_target_sids", []),
            base_severity=incident.get("base_severity"), n8n_execution_id=execution_id,
            approval_blockers=sorted(blockers),
            requires_risk_acceptance="risk_below_lab_floor" in (reasons & permitted),
            requires_out_of_distribution_acceptance=bool(reasons & OUT_OF_DISTRIBUTION_REASONS),
        )

    def review_account(self, body):
        with self.lock:
            return self._account_review(*self._account_record(body["incident_id"]))

    def _reviewed_snapshot_error(self, record, reviewed_hash):
        """Hold live.lock across this check and the subsequent control DB commit.

        Family-agnostic: used before every human-approved dispatch (account and C2).
        """
        if digest(record) != reviewed_hash:
            return "reviewed account evidence changed"
        incident = record["incident"]
        if self.live is None:
            return "live:dispatch_proof_unavailable"
        current, reason = self.live.dispatch_snapshot(
            incident["incident_id"], instant(incident["start_time"])
        )
        if reason:
            return reason
        if (
            not current or current.get("quality_status") != "COMPLETE"
            or digest(current) != reviewed_hash
        ):
            return "live account snapshot no longer matches reviewed evidence"
        if not -5 <= time.time() - instant(incident["end_time"]) <= 600:
            return "incident_not_fresh"
        return None

    def approve_account(self, body):
        with self.lock, self._try_live_lock(
            timeout=self.approval_lock_timeout, operation="approve_account"
        ) as acquired, self.db:
            if not acquired:
                raise self._busy_approval_error(body.get("incident_id"))
            record, execution_id = self._account_record(body["incident_id"])
            reviewed_hash = body.get("evidence_sha256")
            error = self._reviewed_snapshot_error(record, reviewed_hash)
            if error:
                raise ValueError(error)
            review = self._account_review(record, execution_id)
            if review["approval_blockers"]:
                blockers = ", ".join(review["approval_blockers"])
                raise ValueError(f"account approval blocked: {blockers}")
            if body["target"] not in review["account_target_sids"]:
                raise ValueError("SID is not proven by native events in this incident")
            consent = body.get("accept_single_source_risk", False)
            if type(consent) is not bool or (review["requires_risk_acceptance"] and not consent):
                raise ValueError("explicit single-source risk acceptance required")
            ood_consent = body.get("accept_out_of_distribution_risk", False)
            if type(ood_consent) is not bool or (
                review["requires_out_of_distribution_acceptance"] and not ood_consent
            ):
                raise ValueError("explicit out-of-distribution risk acceptance required")
            # One approved intent remains immutable even after rollback.
            prior = self.db.execute(
                "SELECT body FROM jobs WHERE json_extract(body,'$.incident_id')=?",
                (body["incident_id"],),
            ).fetchone()
            if prior:
                job = json.loads(prior["body"])
                if (job["target"] != body["target"]
                        or job.get("approval", {}).get("evidence_sha256") != reviewed_hash):
                    raise ValueError("existing intent binds another SID or evidence revision")
                return job
            if not -5 <= time.time() - instant(record["incident"]["end_time"]) <= 600:
                raise ValueError("incident_not_fresh")
            return self._new_job(
                review["endpoint_id"],
                "disable_account",
                body["target"],
                "HUMAN_APPROVED",
                incident_id=body["incident_id"],
                approval=dict(
                    **review, operator_role="operator",
                    accepted_single_source_risk=review["requires_risk_acceptance"] and consent,
                    accepted_out_of_distribution_risk=(
                        review["requires_out_of_distribution_acceptance"] and ood_consent
                    ),
                ),
            )

    def review_c2(self, body):
        with self.lock:
            return self._c2_review(*self._c2_record(body["incident_id"]))

    def _c2_record(self, key):
        row = self.db.execute(
            "SELECT body,decision,processed FROM incidents WHERE id=?", (key,)
        ).fetchone()
        if not row or not row["processed"] or not row["decision"]:
            raise ValueError("c2 incident requires a completed workflow decision")
        record, prior = json.loads(row["body"]), json.loads(row["decision"])
        if (record["incident"]["family_hint"] != "c2"
                or prior.get("disposition") != "ASSISTED" or not prior.get("n8n_execution_id")):
            raise ValueError("incident has no active assisted c2 decision")
        return record, prior["n8n_execution_id"]

    def _c2_review(self, record, execution_id):
        decision = self._evaluate(record)
        reasons = set(decision["reasons"])
        # A human operator may only waive the model's own confidence reservations and a
        # risk score below the automation floor. Proven destination, two native sources,
        # freshness, context and enrolment stay hard blockers.
        permitted = {"risk_below_lab_floor"} | OUT_OF_DISTRIBUTION_REASONS
        blockers = reasons - permitted
        incident = record["incident"]
        blockers.update(incident.get("review_reasons", []))
        if record.get("closure_error") or record.get("quality_status") != "COMPLETE":
            blockers.add("incomplete_evidence")
        return dict(
            **decision, approval_policy=C2_APPROVAL_POLICY,
            evidence_sha256=digest(record), snapshot_revision=record.get("snapshot_revision"),
            base_severity=incident.get("base_severity"), n8n_execution_id=execution_id,
            approval_blockers=sorted(blockers),
            requires_risk_acceptance="risk_below_lab_floor" in (reasons & permitted),
            requires_out_of_distribution_acceptance=bool(reasons & OUT_OF_DISTRIBUTION_REASONS),
        )

    def approve_c2(self, body):
        with self.lock, self._try_live_lock(
            timeout=self.approval_lock_timeout, operation="approve_c2"
        ) as acquired, self.db:
            if not acquired:
                raise self._busy_approval_error(body.get("incident_id"))
            record, execution_id = self._c2_record(body["incident_id"])
            reviewed_hash = body.get("evidence_sha256")
            error = self._reviewed_snapshot_error(record, reviewed_hash)
            if error:
                raise ValueError(error)
            review = self._c2_review(record, execution_id)
            if review["approval_blockers"]:
                blockers = ", ".join(review["approval_blockers"])
                raise ValueError(f"c2 approval blocked: {blockers}")
            target = review.get("target")
            if not target or body.get("target") != target:
                raise ValueError("target is not the proven destination of this incident")
            consent = body.get("accept_out_of_distribution_risk", False)
            needs_consent = (
                review["requires_out_of_distribution_acceptance"]
                or review["requires_risk_acceptance"]
            )
            if type(consent) is not bool or (needs_consent and not consent):
                raise ValueError("explicit out-of-distribution risk acceptance required")
            # One approved intent remains immutable even after rollback.
            prior = self.db.execute(
                "SELECT body FROM jobs WHERE json_extract(body,'$.incident_id')=?",
                (body["incident_id"],),
            ).fetchone()
            if prior:
                job = json.loads(prior["body"])
                if (job["target"] != target
                        or job.get("approval", {}).get("evidence_sha256") != reviewed_hash):
                    raise ValueError("existing intent binds another target or evidence revision")
                return job
            if not -5 <= time.time() - instant(record["incident"]["end_time"]) <= 600:
                raise ValueError("incident_not_fresh")
            duplicate = self._related_active_job(
                review["endpoint_id"], target, review.get("correlation")
            )
            if duplicate:
                # Same process, same destination, block still active: one task only.
                raise ValueError(
                    "c2_duplicate_of_active_operation:"
                    f"{duplicate['operation_id']}:{duplicate['incident_id']}"
                )
            return self._new_job(
                review["endpoint_id"],
                "block_ip",
                target,
                "HUMAN_APPROVED",
                incident_id=body["incident_id"],
                approval=dict(
                    **review, operator_role="operator",
                    accepted_out_of_distribution_risk=needs_consent and consent,
                ),
            )

    def request_rollback(self, body):
        """Operator-initiated early rollback of any live operation, auto or approved.

        An undelivered job is cancelled outright. A delivered or applied job has its
        lease expiry brought to now and is flagged so the endpoint rolls it back on its
        next poll; the endpoint still proves the rollback with a ROLLED_BACK receipt, so
        the receipt-based verification is unchanged.
        """
        operation = body.get("operation_id")
        if not isinstance(operation, str) or not re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", operation
        ):
            raise ValueError("valid operation_id required")
        with self.lock, self.db:
            row = self.db.execute("SELECT * FROM jobs WHERE id=?", (operation,)).fetchone()
            if not row:
                raise ValueError("unknown operation")
            status = row["status"]
            if status in TERMINAL:
                return {"operation_id": operation, "status": status,
                        "rollback": "already_terminal", **FLAGS}
            now = time.time()
            if status == "QUEUED":
                self.db.execute(
                    "UPDATE jobs SET status='CANCELLED_UNDELIVERED' WHERE id=? AND status='QUEUED'",
                    (operation,),
                )
                self.audit("ROLLBACK_REQUESTED", {
                    "operation_id": operation, "prior": status,
                    "result": "cancelled_before_delivery",
                })
                return {"operation_id": operation, "status": "CANCELLED_UNDELIVERED",
                        "rollback": "cancelled_before_delivery", **FLAGS}
            job = json.loads(row["body"])
            job["rollback_requested_at"] = now
            job["expires_at"] = int(now)
            self.db.execute(
                "UPDATE jobs SET expires=?, body=? WHERE id=?",
                (int(now), canonical(job).decode(), operation),
            )
            self.audit("ROLLBACK_REQUESTED", {
                "operation_id": operation, "prior": status,
                "result": "early_rollback_requested",
            })
            return {"operation_id": operation, "status": status,
                    "rollback": "early_rollback_requested", **FLAGS}

    @staticmethod
    def _c2_identity(record):
        row = record.get("incident") or {}
        if row.get("family_hint") != "c2" or not row.get("start_time"):
            return None
        try:
            start = instant(row["start_time"])
        except (TypeError, ValueError):
            return None
        guids = record.get("network_process_guids") or []
        return dict(
            asset=str(row.get("asset_id", "")).casefold(),
            target=(row.get("indicator_attribution") or {}).get("destination"),
            bucket=math.floor(start / CORRELATION_WINDOW_SECONDS) * CORRELATION_WINDOW_SECONDS,
            guids={str(g).casefold() for g in guids if isinstance(g, str) and g},
        )

    def _correlate(self, record):
        """Link this C2 window to the previous window of the same process and destination.

        Read-only and order independent: the chain is rebuilt from stored evidence
        each time, so processing order inside a tick cannot change the group.
        Same destination without a shared process GUID is reported, never merged.
        """
        me = self._c2_identity(record)
        if me is None:
            return None
        own = record["incident"]["incident_id"]
        by_bucket = {}
        for row in self.db.execute(
            "SELECT id,body FROM incidents WHERE id!=? "
            "AND json_extract(body,'$.incident.family_hint')='c2'", (own,),
        ).fetchall():
            other = self._c2_identity(json.loads(row["body"]))
            if other and other["asset"] == me["asset"]:
                by_bucket.setdefault(other["bucket"], []).append((row["id"], other))

        def previous(current):
            same_target = [
                (key, other) for key, other in sorted(
                    by_bucket.get(current["bucket"] - CORRELATION_WINDOW_SECONDS, [])
                )
                if current["target"] and other["target"] == current["target"]
            ]
            linked = [(k, o) for k, o in same_target if current["guids"] & o["guids"]]
            return (linked[0] if linked else None), [k for k, _ in same_target]

        link, unverified = previous(me)
        chain, shared, current = [], set(), me
        while link and len(chain) < CORRELATION_MAX_CHAIN:
            if not chain:
                shared = me["guids"] & link[1]["guids"]
            chain.append(link[0])
            current = link[1]
            link, _ = previous(current)
        relation = SAME_PROCESS if chain else (UNVERIFIED_PROCESS if unverified else None)
        return dict(
            group_id=chain[-1] if chain else own,
            relation=relation,
            previous_incident_id=chain[0] if chain else None,
            related_incident_ids=chain,
            unverified_related_incident_ids=[] if chain else unverified,
            shared_process_guids=sorted(shared),
            window_start=datetime.fromtimestamp(me["bucket"], UTC).isoformat(),
        )

    def _related_active_job(self, endpoint, target, correlation):
        """Active block of the same target created for an earlier window of this chain."""
        if not correlation or correlation.get("relation") != SAME_PROCESS:
            return None
        chain = set(correlation["related_incident_ids"])
        for row in self.db.execute(
            "SELECT body FROM jobs WHERE endpoint=? AND action='block_ip' AND target=? "
            "AND status NOT IN ('ROLLED_BACK','EXPIRED_UNDELIVERED',"
            "'CANCELLED_UNDELIVERED','NO_MUTATION')",
            (endpoint, target),
        ).fetchall():
            job = json.loads(row["body"])
            if job.get("incident_id") in chain:
                return job
        return None

    def _evaluate(self, record):
        row = record["incident"]
        reasons = []
        probability, prediction = None, None
        ood_features = []
        family = row.get("family_hint")
        endpoint = self.asset_to_endpoint.get(row.get("asset_id", "").casefold())
        if row.get("feature_schema_version") != "features-v5-http-v1":
            reasons.append("schema_mismatch")
        if row.get("observation_quality") != "COMPLETE":
            reasons.append("incomplete_evidence")
        if row.get("context_status") != "AVAILABLE":
            reasons.append("context_unavailable")
        reasons.extend(row.get("review_reasons", []))
        age = time.time() - instant(row["end_time"])
        if not -5 <= age <= 600:
            reasons.append("incident_not_fresh")
        sources = set(record.get("observed_sources", []))
        # Wazuh is a transport, not an independent observation. Source provenance
        # is computed by the live adapter from native telemetry, never HTTP user input.
        sources &= {"sysmon", "windows_security", "suricata"}
        if len(sources) < 2:
            reasons.append("fewer_than_two_observed_sources")
        if not endpoint:
            reasons.append("asset_not_enrolled")
        elif not self.endpoint_ready(endpoint):
            reasons.append("executor_not_ready")
        if family in {"account", "c2"} and "schema_mismatch" not in reasons:
            result = self.predictor({"family": family, "features": row["features"]})
            probability, prediction = (
                result["probability_malicious"],
                result["development_prediction"],
            )
            if not math.isfinite(probability) or not 0 <= probability <= 1:
                raise ValueError("invalid model probability")
            if not prediction or probability < self.config.get("probability_floor", 0.9):
                reasons.append("model_probability_below_lab_floor")
            ood_features = sorted(result.get("out_of_distribution_features") or [])
            if ood_features:
                reasons.append("outside_development_feature_support")
        else:
            reasons.append("unknown_family")
        criticality = self.policies.get(endpoint, {}).get("asset_criticality", 0.5)
        severity = row.get("base_severity", 0)
        if type(severity) not in (int, float) or not 0 <= severity <= 15:
            raise ValueError("invalid severity")
        risk = (
            0.4 * (probability or 0)
            + 0.2 * min(len(sources) / 2, 1)
            + (0.15 * criticality + 0.1 * severity / 15)
        )
        # TI is genuinely UNKNOWN here, contributing zero, never a fabricated clean/malicious hit.
        if risk < self.config.get("risk_floor", 0.65):
            reasons.append("risk_below_lab_floor")
        action, target = None, None
        if family == "c2":
            attribution = row.get("indicator_attribution") or {}
            target = attribution.get("destination")
            if (
                target != row.get("indicator")
                or not attribution.get("history_known")
                or not (attribution.get("evidence_refs"))
            ):
                reasons.append("unproven_target")
            action = "block_ip"
        elif family == "account":
            reasons.append("account_requires_operator_approval")
        return dict(
            incident_id=row["incident_id"],
            endpoint_id=endpoint,
            family=family,
            probability_malicious=probability,
            development_prediction=prediction,
            # Audit which features left the 24-run development support. With any of
            # them the probability is an extrapolation, not a measured accuracy.
            out_of_distribution_features=ood_features,
            risk=risk,
            threat_intelligence="UNKNOWN",
            observed_sources=sorted(sources),
            action=action,
            target=target,
            reasons=sorted(set(reasons)),
            disposition="ASSISTED" if reasons else "LAB_AUTO_CANDIDATE",
            correlation=self._correlate(record),
            decided_at=time.time(),
            **FLAGS,
        )

    def _armed_at(self):
        row = self.db.execute("SELECT value FROM settings WHERE key='armed_at'").fetchone()
        return float(row[0]) if row else None

    @contextmanager
    def _try_live_lock(self, required=True, *, timeout=0.0, operation=None):
        """Acquire live.lock after control.lock (the only nesting order in this process).

        No thread ever waits for control.lock while holding live.lock (ingest, transport
        and finalize take live.lock alone), so a bounded wait here cannot deadlock.
        """
        if self.live is None or not required:
            yield True
            return
        lock = self.live.lock
        acquired = lock.acquire(timeout=timeout) if timeout > 0 else lock.acquire(blocking=False)
        previous = None
        if acquired and operation:
            previous = getattr(self.live, "lock_holder", None)
            self.live.lock_holder = {"operation": operation, "since": time.monotonic()}
        try:
            yield acquired
        finally:
            if acquired:
                if operation:
                    self.live.lock_holder = previous
                lock.release()

    def _busy_approval_error(self, incident_id):
        """Explain a refused approval: who held the live lock, and that nothing changed."""
        holder = getattr(self.live, "lock_holder", None) or {}
        operation = holder.get("operation", "unknown")
        since = holder.get("since")
        held = round(time.monotonic() - since, 1) if isinstance(since, (int, float)) else None
        print(json.dumps({
            "status": "APPROVAL_LIVE_LOCK_BUSY",
            "incident_id": incident_id if isinstance(incident_id, str) else None,
            "waited_seconds": self.approval_lock_timeout,
            "holder_operation": operation,
            "holder_seconds": held,
        }), flush=True)
        held_text = f" for {held}s" if held is not None else ""
        return ValueError(
            f"{BUSY_APPROVAL}: live evidence lock still held by {operation}{held_text} "
            f"after waiting {self.approval_lock_timeout:g}s; no operation was created, "
            "retrying the same approval is safe"
        )

    def _live_auto_guard(self, record):
        """Called under control lock and live lock, never from untrusted replay routes."""
        if self.live is None:
            return None  # isolated control tests only; production main always supplies live
        armed_at = self._armed_at()
        if self.mode() != "LAB_AUTHORIZED" or armed_at is None:
            return "live:authorization_epoch_missing"
        row = record["incident"]
        if not row.get("start_time") or instant(row["start_time"]) < armed_at:
            return "live:incident_precedes_arm"
        if not -5 <= time.time() - instant(row["end_time"]) <= 600:
            return "incident_not_fresh"
        current, reason = self.live.dispatch_snapshot(row["incident_id"], armed_at)
        if reason == "live:late_input_since_arm":
            self.db.execute("UPDATE settings SET value='SHADOW' WHERE key='mode'")
            self._cancel_undelivered_auto()
            self.audit("AUTO_EPOCH_REVIEW_REQUIRED", {"reason": reason})
            self.last_error = reason
        if reason:
            return reason
        if digest(current) != digest(record):
            self.accept_incident(current)
            return "live:conflicting_closure"
        if (
            current.get("quality_status") != "COMPLETE"
            or row.get("observation_quality") != "COMPLETE"
        ):
            return "incomplete_evidence"
        if not -5 <= time.time() - instant(row["end_time"]) <= 600:
            return "incident_not_fresh"
        return None

    def tick(self, execution_id):
        if not isinstance(execution_id, str) or not 1 <= len(execution_id) <= 128:
            raise ValueError("n8n execution_id required")
        # A busy response is NOT evidence of a completed tick. It is deliberately
        # explicit so n8n can record BUSY instead of accumulating blocked requests.
        if not self.tick_gate.acquire(blocking=False):
            return {"status": "BUSY", "jobs_created": 0, "processed": 0,
                    "mode": self.mode(), **FLAGS}
        try:
            initial_mode = self.mode()
            shadow_batch = initial_mode == "SHADOW"
            if self.live:
                records = self.live.finalize(max_windows=24, max_returns=64)
                for record in records:
                    self.accept_incident(record)
                    self.live.acknowledge_finalized(record)
            delivered_outcomes = len(records) if self.live else 0
            created = 0
            processed = 0
            with self.lock, self.db:
                if self.mode() != initial_mode:
                    raise ValueError("mode changed during workflow tick; operator review required")
                rows = self.db.execute(
                    "SELECT * FROM incidents WHERE processed=0 ORDER BY id LIMIT 32"
                ).fetchall()
                for row in rows:
                    record = json.loads(row["body"])
                    decision = self._evaluate(record)
                    decision["n8n_execution_id"] = execution_id
                    if self.mode() == "SHADOW":
                        decision["reasons"].append("lab_shadow")
                        decision["disposition"] = "ASSISTED"
                    if not decision["reasons"]:
                        with self._try_live_lock() as acquired:
                            if not acquired:
                                break
                            reason = self._live_auto_guard(record)
                            if self.mode() != initial_mode:
                                # A guard can disarm or persist a revocation. Never replace it.
                                break
                            if reason in {
                                "live:dispatch_pending_raw",
                                "live:dispatch_proof_unavailable",
                            }:
                                # Temporary transport/recovery condition: retry the decision
                                # on a later tick, still subject to its original freshness.
                                break
                            if reason:
                                decision["reasons"].append(reason)
                                decision["disposition"] = "ASSISTED"
                            elif duplicate := self._related_active_job(
                                decision["endpoint_id"],
                                decision["target"],
                                decision.get("correlation"),
                            ):
                                decision["reasons"].append("c2_duplicate_of_active_operation")
                                decision["duplicate_of_operation_id"] = duplicate["operation_id"]
                                decision["disposition"] = "ASSISTED"
                                self.audit("DUPLICATE_SUPPRESSED", {
                                    "incident_id": row["id"],
                                    "operation_id": duplicate["operation_id"],
                                    "related_incident_id": duplicate["incident_id"],
                                })
                            else:
                                try:
                                    job = self._new_job(
                                        decision["endpoint_id"],
                                        decision["action"],
                                        decision["target"],
                                        "AI_AUTO_LAB",
                                        incident_id=row["id"],
                                    )
                                    decision["operation_id"] = job["operation_id"]
                                    created += 1
                                except ValueError as error:
                                    decision["reasons"].append(str(error))
                                    decision["disposition"] = "ASSISTED"
                            self.db.execute(
                                "UPDATE incidents SET decision=?,processed=1 WHERE id=?",
                                (canonical(decision).decode(), row["id"]),
                            )
                            self.audit("DECISION", decision)
                            self.db.commit()
                            processed += 1
                        # At most one targeted native recheck per tick.
                        if self.live is not None:
                            break
                        continue
                    self.db.execute(
                        "UPDATE incidents SET decision=?,processed=1 WHERE id=?",
                        (canonical(decision).decode(), row["id"]),
                    )
                    self.audit("DECISION", decision)
                    processed += 1
                more_pending = bool(self.db.execute(
                    "SELECT 1 FROM incidents WHERE processed=0 LIMIT 1"
                ).fetchone())
            return {
                "status": "SHADOW_BATCH_APPLIED" if shadow_batch else "TICK_APPLIED",
                "jobs_created": created,
                "processed": processed,
                "delivered_outcomes": delivered_outcomes,
                "more_pending_decisions": more_pending,
                # A zero here does not imply finalized source windows are exhausted.
                "live_reconciliation_bounded": self.live is not None,
                "mode": self.mode(),
                **FLAGS,
            }
        finally:
            self.tick_gate.release()

    def poll(self, endpoint, body):
        policy = self.policies.get(endpoint)
        if body.get("endpoint_id") != endpoint or not policy:
            raise PermissionError("endpoint identity mismatch")
        canary = body.get("canary", {})
        if body.get("hostname", "").casefold() != policy["hostname"].casefold() or (
            body.get("policy_sha256") != self.policy_hashes[endpoint]
            or body.get("canary_passed") is not True
            or canary.get("principal_sid") != "S-1-5-18"
            or canary.get("policy_sha256") != self.policy_hashes[endpoint]
            or not -5 <= time.time() - instant(canary.get("observed_at", 0)) <= 86400
        ):
            raise ValueError("endpoint SYSTEM canary or policy mismatch")
        with self.lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO heartbeats VALUES (?,?,?)",
                (endpoint, time.time(), canonical(body).decode()),
            )
            jobs = self.db.execute(
                "SELECT id,body FROM jobs WHERE endpoint=? AND expires>? "
                "AND status IN ('QUEUED','DELIVERED','PREPARED') "
                "AND (?='LAB_AUTHORIZED' OR json_extract(body,'$.authority')!='AI_AUTO_LAB') "
                "ORDER BY rowid LIMIT 8",
                (endpoint, time.time(), self.mode()),
            ).fetchall()
            recheck_live = self.live is not None and any(
                json.loads(r["body"]).get("authority") in {"AI_AUTO_LAB", "HUMAN_APPROVED"}
                for r in jobs
            )
            with self._try_live_lock(recheck_live) as acquired:
                deliverable = []
                checked_auto = False
                for job_row in jobs:
                    job = json.loads(job_row["body"])
                    if not acquired and job["authority"] in {"AI_AUTO_LAB", "HUMAN_APPROVED"}:
                        continue
                    if job["authority"] == "HUMAN_APPROVED":
                        approval = job.get("approval", {})
                        policy_name = approval.get("approval_policy")
                        if policy_name == ACCOUNT_APPROVAL_POLICY:
                            recorder = self._account_record
                        elif policy_name == C2_APPROVAL_POLICY:
                            recorder = self._c2_record
                        else:
                            continue
                        try:
                            record, _ = recorder(job["incident_id"])
                        except ValueError:
                            continue
                        if self._reviewed_snapshot_error(record, approval["evidence_sha256"]):
                            continue
                    if self.live is not None and job.get("authority") == "AI_AUTO_LAB":
                        if checked_auto or self.mode() != "LAB_AUTHORIZED":
                            continue
                        checked_auto = True
                        incident_row = self.db.execute(
                            "SELECT body FROM incidents WHERE id=?", (job["incident_id"],)
                        ).fetchone()
                        reason = (self._live_auto_guard(json.loads(incident_row["body"]))
                                  if incident_row else "live:dispatch_window_unavailable")
                        if reason or time.time() >= job["expires_at"]:
                            continue
                    deliverable.append(job_row)
                if self.mode() != "LAB_AUTHORIZED":
                    deliverable = [r for r in deliverable
                                   if json.loads(r["body"]).get("authority") != "AI_AUTO_LAB"]
                jobs = [r for r in deliverable if json.loads(r["body"])["expires_at"] > time.time()]
                self.db.executemany(
                    "UPDATE jobs SET status='DELIVERED' WHERE id=? AND status='QUEUED'",
                    [(row["id"],) for row in jobs],
                )
                # Operations the operator asked to roll back early, regardless of TTL or
                # applied state. The endpoint force-rolls these back and returns receipts.
                rollbacks = [
                    r["id"] for r in self.db.execute(
                        "SELECT id FROM jobs WHERE endpoint=? AND status NOT IN "
                        "('ROLLED_BACK','EXPIRED_UNDELIVERED','CANCELLED_UNDELIVERED','NO_MUTATION') "
                        "AND json_extract(body,'$.rollback_requested_at') IS NOT NULL ORDER BY rowid",
                        (endpoint,),
                    ).fetchall()
                ]
                self.db.commit()
        wire_fields = {
            "operation_id",
            "endpoint_id",
            "action",
            "target",
            "created_at",
            "expires_at",
            "policy_sha256",
        }
        return {
            "jobs": [
                {key: value for key, value in json.loads(row["body"]).items() if key in wire_fields}
                for row in jobs
            ],
            "rollbacks": rollbacks,
        }

    def receipt(self, endpoint, body):
        if endpoint != body.get("endpoint_id"):
            raise PermissionError("endpoint mismatch")
        if body.get("status") not in RECEIPTS or len(str(body.get("detail", ""))) > 8192:
            raise ValueError("invalid receipt")
        if not -60 <= time.time() - instant(body["observed_at"]) <= 7 * 86400:
            raise ValueError("invalid receipt time")
        with self.lock, self.db:
            row = self.db.execute(
                "SELECT * FROM jobs WHERE id=?", (body["operation_id"],)
            ).fetchone()
            if not row or row["endpoint"] != endpoint:
                raise PermissionError("operation does not belong to endpoint")
            status = body["status"]
            mutation_seen = self.db.execute(
                "SELECT 1 FROM receipts WHERE operation=? AND "
                "json_extract(body,'$.status') IN ('APPLIED','ROLLBACK_FAILED','FAILED') LIMIT 1",
                (row["id"],),
            ).fetchone()
            if status == "NO_MUTATION" and (mutation_seen or row["status"] == "FAILED"):
                raise ValueError("mutation history requires OS rollback proof, not NO_MUTATION")
            self.db.execute(
                "INSERT OR IGNORE INTO receipts(operation,at,hash,body) VALUES (?,?,?,?)",
                (row["id"], time.time(), digest(body), canonical(body).decode()),
            )
            contradictory = False
            if row["status"] in TERMINAL and status in {"APPLIED", "ROLLBACK_FAILED", "FAILED"}:
                restored = self.db.execute(
                    "SELECT body FROM receipts WHERE operation=? AND "
                    "json_extract(body,'$.status')='ROLLED_BACK' ORDER BY id DESC LIMIT 1",
                    (row["id"],),
                ).fetchone()
                # A delayed observation older than successful rollback cannot undo it.
                contradictory = not (
                    row["status"] == "ROLLED_BACK"
                    and restored
                    and instant(body["observed_at"])
                    <= instant(json.loads(restored["body"])["observed_at"])
                )
            if contradictory:
                self.db.execute("UPDATE jobs SET status='ROLLBACK_FAILED' WHERE id=?", (row["id"],))
                self.db.execute("UPDATE settings SET value='SHADOW' WHERE key='mode'")
                self._cancel_undelivered_auto()
                self.audit("CONTRADICTORY_ENDPOINT_RECEIPT", body)
                self.last_error = "contradictory_endpoint_receipt_requires_console_review"
                return {"accepted": True, "review_required": True}
            if row["status"] not in TERMINAL and not (
                status == "PREPARED"
                and row["status"] not in {"QUEUED", "DELIVERED"}
                or status == "FAILED"
                and row["status"] in {"APPLIED", "ROLLBACK_FAILED"}
            ):
                self.db.execute("UPDATE jobs SET status=? WHERE id=?", (status, row["id"]))
        return {"accepted": True, "functional_verification": "NOT_INFERRED_FROM_RECEIPT"}

    def state(self):
        # Snapshot controller rows under lock, then decode outside it.
        # Preserve the existing full-export API contract.
        with self.lock:
            mode = self.mode()
            jobs = self.db.execute(
                "SELECT body,status FROM jobs ORDER BY rowid"
            ).fetchall()
            decisions = self.db.execute(
                "SELECT decision FROM incidents WHERE decision IS NOT NULL"
            ).fetchall()
            receipts = self.db.execute(
                "SELECT body FROM receipts"
            ).fetchall()
            endpoints = {
                key: {
                    "ready": self.endpoint_ready(key),
                    "policy_sha256": self.policy_hashes[key],
                }
                for key in self.policies
            }
            last_error = self.last_error
            model = getattr(self, "model_identity", None)

        return dict(
            mode=mode,
            jobs=[
                {**json.loads(row["body"]), "status": row["status"]}
                for row in jobs
            ],
            decisions=[
                json.loads(row["decision"])
                for row in decisions
            ],
            receipts=[
                json.loads(row["body"]) for row in receipts
            ],
            endpoints=endpoints,
            last_error=last_error,
            live=self.live.status() if self.live else None,
            model=model,
            **FLAGS,
        )


def make_handler(control, *, internal=False):
    class Handler(BaseHTTPRequestHandler):
        server_version = "DATNLab/1"
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass  # Never log tokens, raw input or private endpoint details.

        def reply(self, code, body):
            data = canonical(body)
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if code >= 400:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def handle_route(self):
            if self.path == "/health" and self.command == "GET":
                return {"status": "ok", "scope": "OWNER_AUTHORIZED_LAB", **FLAGS}
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                raise PermissionError("credential required")
            role, endpoint = control.authenticate(auth[7:])
            body = {}
            if self.command == "POST":
                lengths = self.headers.get_all("Content-Length", [])
                if len(lengths) != 1 or self.headers.get("Transfer-Encoding"):
                    raise ValueError("one Content-Length and no Transfer-Encoding required")
                length = int(self.headers.get("Content-Length", "-1"))
                # Signed raw batch has up to 2MiB; its base64 envelope is larger.
                if not 0 < length <= 3 * 1024 * 1024:
                    raise ValueError("request must be 1..3145728 bytes")
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError("JSON object required")
            if internal and role != "workflow":
                raise PermissionError("internal listener is reserved for n8n workflow")
            if self.command == "GET" and self.path == "/v1/ready" and role == "operator":
                return control.state()
            if self.command == "GET" and self.path == "/v1/operator/state" and role == "operator":
                return control.state()
            if self.command != "POST":
                raise PermissionError("route not authorized")
            if self.path == "/v1/ingest" and role == "ingest":
                from lab_runtime.live import verify_envelope

                batch = verify_envelope(
                    body,
                    control.config["credentials"]["ingest"],
                    Path(control.config["state_dir"]) / "nonces.sqlite3",
                )
                return control.live.ingest(batch)
            if self.path == "/v1/transport" and role == "ingest":
                from lab_runtime.live import verify_envelope

                watermark = verify_envelope(
                    body,
                    control.config["credentials"]["ingest"],
                    Path(control.config["state_dir"]) / "nonces.sqlite3",
                )
                return control.live.transport(watermark)
            if self.path == "/v1/workflow/tick" and role == "workflow":
                return control.tick(body.get("execution_id"))
            if self.path == "/v1/executor/poll" and role == "executor":
                return control.poll(endpoint, body)
            if self.path == "/v1/executor/receipts" and role == "executor":
                return control.receipt(endpoint, body)
            if role in ("operator", "approver"):
                # Review, approval and early rollback: available to the scoped approver
                # credential (Telegram relay/bot) as well as the full operator.
                if self.path == "/v1/operator/review-account":
                    return control.review_account(body)
                if self.path == "/v1/operator/approve-account":
                    return control.approve_account(body)
                if self.path == "/v1/operator/review-c2":
                    return control.review_c2(body)
                if self.path == "/v1/operator/approve-c2":
                    return control.approve_c2(body)
                if self.path == "/v1/operator/rollback":
                    return control.request_rollback(body)
            if role == "operator":
                if self.path == "/v1/operator/arm" and body.get("mode") == "LAB_AUTHORIZED":
                    return control.arm()
                if self.path == "/v1/operator/disarm":
                    return control.disarm()
                if self.path == "/v1/operator/jobs":
                    return control.functional_job(body)
            raise PermissionError("route not authorized")

        def execute(self):
            self.connection.settimeout(15)
            try:
                self.reply(200, self.handle_route())
            except PermissionError as error:
                self.reply(403, {"error": "FORBIDDEN", "detail": str(error)})
            except (ValueError, KeyError, TypeError) as error:
                self.reply(400, {"error": "INVALID_REQUEST", "detail": str(error)[:256]})
            except Exception as error:
                frames = []
                trace = error.__traceback__
                while trace is not None:
                    frames.append({
                        "function": trace.tb_frame.f_code.co_name,
                        "line": trace.tb_lineno,
                    })
                    trace = trace.tb_next
                print(json.dumps({
                    "status": "LAB_SERVICE_INTERNAL_ERROR",
                    "exception_type": type(error).__name__,
                    "frames": frames[-6:],
                }), flush=True)
                control.last_error = "request_failed_check_local_service_log"
                self.reply(500, {"error": "INTERNAL_ERROR"})

        do_GET = execute
        do_POST = execute

    return Handler


def main():
    # Imports with native wheels are deliberately deferred so policy tests are portable.
    import importlib.util
    import sys

    root = Path(__file__).resolve().parents[3]
    sys.path.insert(0, str(root))
    spec = importlib.util.spec_from_file_location(
        "saved_predict", root / "docs/development-runtime/predict.py"
    )
    saved = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(saved)
    config = json.loads(Path(os.environ["LAB_CONFIG"]).read_text(encoding="utf-8"))
    payload, schema = saved.load_archive(config["model_archive"], config["model_sha256"])
    import io
    import tarfile

    raw = Path(config["model_archive"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != config["model_sha256"]:
        raise ValueError("model archive changed during startup")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        eda = json.load(archive.extractfile("development-model/eda_train.json"))

    def predict(row):
        result = saved.predict_records(payload, schema, [row])[0]
        order = payload["families"][row["family"]]["feature_order"]
        result["out_of_distribution_features"] = support_violations(row, eda, order)
        return result

    from lab_runtime.live import LiveAdapter

    live = LiveAdapter(Path(config["state_dir"]) / "live")
    control = Control(config, predictor=predict, live=live)
    control.model_identity = dict(
        model_version=payload["metadata"]["model_version"],
        feature_schema_version=schema["version"],
        archive_sha256=config["model_sha256"],
        **FLAGS,
    )
    handler = make_handler(control)
    external = ThreadingHTTPServer(
        (config.get("bind", "0.0.0.0"), config.get("port", 8443)), handler
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(config["tls_cert"], config["tls_key"])
    external.socket = context.wrap_socket(external.socket, server_side=True)
    # This listener has NO published host port. It exists only for existing n8n's
    # private Docker network, where a separate workflow credential is still required.
    internal = ThreadingHTTPServer(
        ("0.0.0.0", config.get("internal_port", 8080)), make_handler(control, internal=True)
    )
    threading.Thread(target=internal.serve_forever, daemon=True).start()
    print(
        json.dumps(
            {
                "status": "LAB_SERVICE_STARTED",
                "model_version": payload["metadata"]["model_version"],
                "schema": schema["version"],
                "mode": control.mode(),
                **FLAGS,
            }
        ),
        flush=True,
    )
    external.serve_forever()


if __name__ == "__main__":
    main()

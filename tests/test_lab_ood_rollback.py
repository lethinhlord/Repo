"""Human approval of out-of-distribution incidents and operator early rollback.

These exercises reuse the control-plane fixtures and never mutate the host OS. The
model is faked to report an out-of-distribution / below-floor incident, as a real
attack tool (Sliver beacon, netexec brute force) does against the narrow development
model. The operator may waive only the model's confidence reservations; proven target,
two native sources and freshness stay hard blockers.
"""

import importlib
import json
import threading
import time

import pytest

from test_lab_control import DispatchLiveStub, engine, enroll, incident

SERVICE = importlib.import_module("lab_runtime.service")


def ood_predictor(probability=0.72, prediction=1, features=("remote_logon_ratio",)):
    return lambda row: dict(
        probability_malicious=probability,
        development_prediction=prediction,
        development_threshold=0.5,
        out_of_distribution_features=list(features),
    )


@pytest.fixture
def c2(tmp_path):
    """A C2 incident the model flags outside its training (real Sliver-style beacon)."""
    control = engine(tmp_path)
    enroll(control)
    control.arm()
    control.predictor = ood_predictor()
    now = time.time()
    record = dict(
        incident=dict(
            incident_id="i-c2", asset_id="WIN11-TARGET", family_hint="c2",
            feature_schema_version="features-v5-http-v1", features={},
            observation_quality="COMPLETE", context_status="AVAILABLE", review_reasons=[],
            start_time=now, end_time=now, base_severity=12,
            indicator="10.40.0.10",
            indicator_attribution=dict(
                destination="10.40.0.10", history_known=True, evidence_refs=["flow-1", "flow-2"],
            ),
        ),
        observed_sources=["sysmon", "suricata"], quality_status="COMPLETE",
        snapshot_revision="c2-revision-1", finalized_at=now,
    )
    control.live = DispatchLiveStub(record)
    return control


def c2_review(control):
    assert control.tick("n8n-c2")["jobs_created"] == 0
    return control.review_c2({"incident_id": "i-c2"})


def c2_body(review, **overrides):
    body = dict(
        incident_id=review["incident_id"], target=review["target"],
        evidence_sha256=review["evidence_sha256"], accept_out_of_distribution_risk=True,
    )
    body.update(overrides)
    return body


def test_c2_assisted_when_model_reports_out_of_distribution(c2):
    review = c2_review(c2)
    assert review["family"] == "c2"
    assert review["disposition"] == "ASSISTED"
    assert review["approval_policy"] == SERVICE.C2_APPROVAL_POLICY
    assert review["requires_out_of_distribution_acceptance"] is True
    assert "outside_development_feature_support" in review["reasons"]
    assert review["approval_blockers"] == []
    assert c2.state()["jobs"] == []


def test_decision_names_the_features_outside_development_support(c2):
    review = c2_review(c2)
    assert review["out_of_distribution_features"] == ["remote_logon_ratio"]
    c2.predictor = ood_predictor(features=())
    assert c2.review_c2({"incident_id": "i-c2"})["out_of_distribution_features"] == []


def test_c2_human_approval_blocks_without_explicit_consent(c2):
    review = c2_review(c2)
    with pytest.raises(ValueError, match="out-of-distribution"):
        c2.approve_c2(c2_body(review, accept_out_of_distribution_risk=False))
    assert c2.state()["jobs"] == []


def test_c2_human_approval_creates_bound_block_operation(c2):
    review = c2_review(c2)
    job = c2.approve_c2(c2_body(review))
    assert job["authority"] == "HUMAN_APPROVED"
    assert job["action"] == "block_ip" and job["target"] == "10.40.0.10"
    assert job["approval"]["approval_policy"] == SERVICE.C2_APPROVAL_POLICY
    assert job["approval"]["accepted_out_of_distribution_risk"] is True
    # The approved intent is immutable and idempotent.
    assert c2.approve_c2(c2_body(review))["operation_id"] == job["operation_id"]
    delivered = enroll(c2)["jobs"]
    assert [j["operation_id"] for j in delivered] == [job["operation_id"]]


def test_c2_consent_cannot_waive_unproven_target(c2):
    c2.live.record["incident"]["indicator_attribution"]["history_known"] = False
    review = c2_review(c2)
    assert "unproven_target" in review["approval_blockers"]
    with pytest.raises(ValueError, match="c2 approval blocked"):
        c2.approve_c2(c2_body(review))
    assert c2.state()["jobs"] == []


def test_c2_consent_cannot_waive_single_source(c2):
    c2.live.record["observed_sources"] = ["suricata"]
    review = c2_review(c2)
    assert "fewer_than_two_observed_sources" in review["approval_blockers"]
    with pytest.raises(ValueError, match="c2 approval blocked"):
        c2.approve_c2(c2_body(review))


def test_c2_approval_rejects_target_other_than_proven_destination(c2):
    review = c2_review(c2)
    with pytest.raises(ValueError, match="proven destination"):
        c2.approve_c2(c2_body(review, target="10.20.0.1"))


def test_c2_approval_requires_matching_evidence_digest(c2):
    review = c2_review(c2)
    with pytest.raises(ValueError):
        c2.approve_c2(c2_body(review, evidence_sha256="0" * 64))
    assert c2.state()["jobs"] == []


# --- Account out-of-distribution (real netexec brute force over SMB) ----------------


def account_ood(tmp_path):
    control = engine(tmp_path)
    enroll(control)
    control.predictor = ood_predictor(probability=0.99)
    now = time.time()
    record = dict(
        incident=dict(
            incident_id="i-account", asset_id="WIN11-TARGET", family_hint="account",
            feature_schema_version="features-v5-http-v1", features={},
            observation_quality="COMPLETE", context_status="AVAILABLE", review_reasons=[],
            start_time=now - 60, end_time=now, base_severity=5,
        ),
        observed_sources=["windows_security"], account_target_sids=["S-1-5-21-1-2-3-1001"],
        quality_status="COMPLETE", snapshot_revision="account-ood-1", finalized_at=now,
    )
    control.live = DispatchLiveStub(record)
    return control


def test_account_out_of_distribution_needs_both_consents(tmp_path):
    control = account_ood(tmp_path)
    assert control.tick("n8n-account-ood")["jobs_created"] == 0
    review = control.review_account({"incident_id": "i-account"})
    assert review["requires_out_of_distribution_acceptance"] is True
    assert review["requires_risk_acceptance"] is True
    assert review["approval_blockers"] == []
    base = dict(
        incident_id="i-account", target="S-1-5-21-1-2-3-1001",
        evidence_sha256=review["evidence_sha256"],
    )
    # Single-source consent alone is not enough for an out-of-distribution incident.
    with pytest.raises(ValueError, match="out-of-distribution"):
        control.approve_account({**base, "accept_single_source_risk": True})
    job = control.approve_account({
        **base, "accept_single_source_risk": True, "accept_out_of_distribution_risk": True,
    })
    assert job["authority"] == "HUMAN_APPROVED" and job["action"] == "disable_account"
    assert job["approval"]["accepted_out_of_distribution_risk"] is True


# --- Early operator rollback --------------------------------------------------------


def applied_auto_operation(tmp_path):
    """Arm, auto-block a clean in-distribution C2 case, and record an APPLIED receipt."""
    control = engine(tmp_path)
    enroll(control)
    control.arm()
    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = time.time()
    control.live = DispatchLiveStub(row)
    assert control.tick("n8n-auto")["jobs_created"] == 1
    job = control.state()["jobs"][0]
    control.receipt("win11", dict(
        endpoint_id="win11", operation_id=job["operation_id"], status="APPLIED",
        observed_at=int(time.time()),
    ))
    return control, job["operation_id"]


def test_rollback_cancels_undelivered_operation(c2):
    review = c2_review(c2)
    job = c2.approve_c2(c2_body(review))
    result = c2.request_rollback({"operation_id": job["operation_id"]})
    assert result["rollback"] == "cancelled_before_delivery"
    assert enroll(c2)["jobs"] == []
    statuses = {j["operation_id"]: j["status"] for j in c2.state()["jobs"]}
    assert statuses[job["operation_id"]] == "CANCELLED_UNDELIVERED"


def test_rollback_requests_early_undo_for_applied_operation(tmp_path):
    control, operation = applied_auto_operation(tmp_path)
    result = control.request_rollback({"operation_id": operation})
    assert result["rollback"] == "early_rollback_requested"
    polled = enroll(control)
    assert operation in polled["rollbacks"]


def test_rollback_on_terminal_operation_is_noop(tmp_path):
    control, operation = applied_auto_operation(tmp_path)
    control.receipt("win11", dict(
        endpoint_id="win11", operation_id=operation, status="ROLLED_BACK",
        observed_at=int(time.time()),
    ))
    result = control.request_rollback({"operation_id": operation})
    assert result["rollback"] == "already_terminal"


def test_rollback_rejects_unknown_or_malformed_operation(tmp_path):
    control, _ = applied_auto_operation(tmp_path)
    with pytest.raises(ValueError, match="operation_id"):
        control.request_rollback({"operation_id": "not-a-uuid"})
    with pytest.raises(ValueError, match="unknown operation"):
        control.request_rollback({"operation_id": "00000000-0000-0000-0000-000000000000"})


# --- Scoped approver credential -----------------------------------------------------


def test_scoped_approver_credential_is_recognised(tmp_path):
    template = engine(tmp_path / "template")
    config = dict(template.config)
    config["state_dir"] = str(tmp_path / "scoped")
    config["credentials"] = {**template.config["credentials"], "approver": "a" * 40}
    fresh = SERVICE.Control(config, predictor=template.predictor, live=None)
    assert fresh.authenticate("a" * 40) == ("approver", None)
    assert fresh.authenticate("o" * 40) == ("operator", None)


def test_duplicate_approver_credential_is_rejected(tmp_path):
    template = engine(tmp_path / "template")
    config = dict(template.config)
    config["state_dir"] = str(tmp_path / "dup")
    config["credentials"] = {**template.config["credentials"], "approver": "o" * 40}
    with pytest.raises(ValueError, match="distinct"):
        SERVICE.Control(config, predictor=template.predictor, live=None)


# --- Read-only MTTD/MTTR timeline ---------------------------------------------------


def _metrics_module():
    import importlib.util
    path = (
        __import__("pathlib").Path(__file__).resolve().parents[1]
        / "docs/lab-response/deploy/demo-metrics.py"
    )
    spec = importlib.util.spec_from_file_location("demo_metrics", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_metrics_reports_stage_latencies(tmp_path):
    control, operation = applied_auto_operation(tmp_path)
    control.receipt("win11", dict(
        endpoint_id="win11", operation_id=operation, status="ROLLED_BACK",
        observed_at=int(time.time()),
    ))
    metrics = _metrics_module()
    report = metrics.collect(str(tmp_path / "control.sqlite3"))
    row = next(r for r in report if r["operation_id"] == operation)
    assert row["family"] == "c2"
    assert row["mttr_seconds"] is not None
    assert row["exposure_seconds"] is not None and row["exposure_seconds"] >= 0


def test_demo_metrics_instant_accepts_epoch_and_iso8601():
    metrics = _metrics_module()
    epoch = 1797491400.0  # 2026-12-17T07:10:00Z
    assert metrics._instant(epoch) == epoch
    assert metrics._instant(int(epoch)) == epoch
    assert metrics._instant(str(int(epoch))) == epoch
    assert metrics._instant("2026-12-17T07:10:00Z") == epoch
    assert metrics._instant("2026-12-17T07:10:00+00:00") == epoch
    assert metrics._instant("2026-12-17T14:10:00+07:00") == epoch
    assert metrics._instant("2026-12-17T07:10:00.250000Z") == epoch + 0.25
    # Naive ISO is rejected like lab_runtime.service.instant(): no local-time guess.
    for bad in (None, "", True, "2026-12-17T07:10:00", "not-a-time", float("nan")):
        assert metrics._instant(bad) is None


def _iso(instant):
    from datetime import UTC, datetime
    return datetime.fromtimestamp(instant, UTC).isoformat().replace("+00:00", "Z")


def test_demo_metrics_measures_mttd_from_iso8601_start_time(tmp_path):
    control = engine(tmp_path)
    enroll(control)
    control.arm()
    # Back-date arming so a window that started 42 s ago is still eligible.
    control.db.execute(
        "UPDATE settings SET value=? WHERE key='armed_at'", (str(time.time() - 120),)
    )
    control.db.commit()
    row = incident()
    row["quality_status"] = "COMPLETE"
    started = time.time() - 42
    row["incident"]["start_time"] = _iso(started)
    row["incident"]["end_time"] = _iso(time.time())
    control.live = DispatchLiveStub(row)
    assert control.tick("n8n-auto")["jobs_created"] == 1
    operation = control.state()["jobs"][0]["operation_id"]
    control.receipt("win11", dict(
        endpoint_id="win11", operation_id=operation, status="APPLIED",
        observed_at=int(time.time()) + 1,
    ))
    report = _metrics_module().collect(str(tmp_path / "control.sqlite3"))
    row = next(r for r in report if r["operation_id"] == operation)
    assert row["authority"] == "AI_AUTO_LAB"
    assert 41 <= row["mttd_seconds"] <= 60
    assert row["mttr_seconds"] is not None and row["mttr_seconds"] >= 0


def test_demo_metrics_links_operator_approved_job_by_incident(c2):
    review = c2_review(c2)
    decision = json.loads(c2.db.execute(
        "SELECT decision FROM incidents WHERE id='i-c2'"
    ).fetchone()[0])
    assert decision.get("operation_id") is None  # approval does not rewrite the decision
    job = c2.approve_c2(c2_body(review))
    for status in ("APPLIED", "ROLLED_BACK"):
        c2.receipt("win11", dict(
            endpoint_id="win11", operation_id=job["operation_id"], status=status,
            observed_at=int(time.time()) + 1,
        ))
    path = c2.db.execute("PRAGMA database_list").fetchone()[2]
    report = _metrics_module().collect(path)
    row = next(r for r in report if r["incident_id"] == "i-c2")
    assert row["disposition"] == "ASSISTED"
    assert row["operation_id"] == job["operation_id"]
    assert row["authority"] == job["authority"]
    assert row["mttd_seconds"] is not None and row["mttd_seconds"] >= 0
    assert row["mttr_seconds"] is not None and row["mttr_seconds"] >= 0
    assert row["exposure_seconds"] is not None and row["exposure_seconds"] >= 0

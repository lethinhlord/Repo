"""Control-plane tests use a fake estimator and never mutate the host OS."""

import importlib
import json
import sys
import time
from pathlib import Path

import pytest

COMPANION = Path(__file__).resolve().parents[1] / "docs/lab-response"
sys.path.insert(0, str(COMPANION))


def engine(tmp_path):
    module = importlib.import_module("lab_runtime.service")
    policy = dict(
        endpoint_id="win11",
        hostname="WIN11-TARGET",
        allowed_ips=["10.40.0.10"],
        allowed_account_sids=["S-1-5-21-1-2-3-1001"],
        protected_ips=["10.20.0.1"],
        protected_account_sids=[],
        management=[dict(address="10.20.0.1", protocol="TCP", port=8443)],
        ttl_seconds=60,
        enabled_actions=["block_ip", "disable_account"],
    )
    config = dict(
        mode="SHADOW",
        state_dir=str(tmp_path),
        credentials=dict(
            operator="o" * 40, workflow="w" * 40, ingest="i" * 40, executors={"win11": "e" * 40}
        ),
        endpoints=[dict(policy=policy, policy_sha256=module.digest(policy))],
        probability_floor=0.9,
        risk_floor=0.65,
    )
    control = module.Control(
        config,
        predictor=lambda row: dict(
            probability_malicious=0.99, development_prediction=1, development_threshold=0.5
        ),
        live=None,
    )
    return control


def enroll(control):
    body = dict(
        endpoint_id="win11",
        hostname="WIN11-TARGET",
        policy_sha256=control.policy_hashes["win11"],
        canary_passed=True,
        canary=dict(
            principal_sid="S-1-5-18",
            policy_sha256=control.policy_hashes["win11"],
            observed_at=int(time.time()),
        ),
    )
    return control.poll("win11", body)


def incident():
    return dict(
        incident=dict(
            incident_id="i-1",
            asset_id="WIN11-TARGET",
            feature_schema_version="features-v5-http-v1",
            family_hint="c2",
            features={},
            observation_quality="COMPLETE",
            context_status="AVAILABLE",
            review_reasons=[],
            end_time=time.time(),
            base_severity=12,
            indicator="10.40.0.10",
            indicator_attribution=dict(
                destination="10.40.0.10", history_known=True, evidence_refs=["a", "b"]
            ),
        ),
        observed_sources=["sysmon", "suricata"],
    )


def test_default_shadow_and_role_boundaries(tmp_path):
    c = engine(tmp_path)
    assert c.authenticate("w" * 40) == ("workflow", None)
    assert c.authenticate("e" * 40) == ("executor", "win11")
    with pytest.raises(PermissionError):
        c.authenticate("bad")
    c.accept_incident(incident())
    assert c.tick("execution-1")["jobs_created"] == 0


def test_native_canary_required_before_arm(tmp_path):
    c = engine(tmp_path)
    with pytest.raises(ValueError, match="canary"):
        c.arm()
    enroll(c)
    assert c.arm()["mode"] == "LAB_AUTHORIZED"


def test_dispatch_is_idempotent_and_does_not_extend_ttl(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    c.accept_incident(incident())
    assert c.tick("execution-1")["jobs_created"] == 1
    first = c.state()["jobs"][0]
    assert c.tick("execution-2")["jobs_created"] == 0
    assert c.state()["jobs"][0]["expires_at"] == first["expires_at"]
    assert first["authority"] == "AI_AUTO_LAB"
    assert c.state()["automation_eligible"] is False


@pytest.mark.parametrize("change", ["quality", "context", "source", "old", "protected"])
def test_incomplete_old_or_unattributed_data_cannot_act(tmp_path, change):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    row = incident()
    if change == "quality":
        row["incident"]["observation_quality"] = "PARTIAL"
    if change == "context":
        row["incident"]["context_status"] = "FUTURE"
    if change == "source":
        row["observed_sources"] = ["sysmon"]
    if change == "old":
        row["incident"]["end_time"] = time.time() - 3600
    if change == "protected":
        row["incident"]["indicator_attribution"]["destination"] = "10.20.0.1"
    c.accept_incident(row)
    assert c.tick("exec")["jobs_created"] == 0


def test_functional_action_is_separate_and_receipt_cannot_skip_rollback(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    job = c.functional_job(
        dict(endpoint_id="win11", action="block_ip", target="10.40.0.10", purpose="FUNCTIONAL_TEST")
    )
    assert job["authority"] == "FUNCTIONAL_TEST"
    body = dict(
        endpoint_id="win11",
        operation_id=job["operation_id"],
        status="APPLIED",
        detail="OS readback",
        observed_at=int(time.time()),
    )
    with pytest.raises(PermissionError):
        c.receipt("other", body)
    c.receipt("win11", body)
    assert c.state()["jobs"][0]["status"] == "APPLIED"
    with pytest.raises(ValueError, match="lease"):
        c.functional_job(
            dict(
                endpoint_id="win11",
                action="block_ip",
                target="10.40.0.10",
                purpose="FUNCTIONAL_TEST",
            )
        )
    c.receipt("win11", {**body, "status": "ROLLED_BACK"})
    assert c.state()["jobs"][0]["status"] == "ROLLED_BACK"
    # A delayed duplicate APPLIED must not roll a terminal state backwards.
    c.receipt("win11", body)
    assert c.state()["jobs"][0]["status"] == "ROLLED_BACK"


def test_conflicting_incident_and_policy_are_not_silently_replaced(tmp_path):
    c = engine(tmp_path)
    row = incident()
    c.accept_incident(row)
    row["incident"]["features"]["changed"] = 1
    assert c.accept_incident(row) is False
    assert c.mode() == "SHADOW"
    assert c.state()["decisions"][0]["disposition"] == "REVOKED_REQUIRES_REVIEW"
    config = json.loads(json.dumps(c.config))
    config["endpoints"][0]["policy"]["ttl_seconds"] = 70
    with pytest.raises(ValueError, match="policy"):
        type(c)(config, predictor=lambda row: {}, live=None)


def test_late_revocation_and_disarm_cannot_deliver_old_auto_decision(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    row = incident()
    c.accept_incident(row)
    c.tick("exec")
    changed = json.loads(json.dumps(row))
    changed["incident"]["observation_quality"] = "PARTIAL"
    changed["incident"]["review_reasons"] = ["live:closure_invalidated"]
    assert c.accept_incident(changed) is False
    assert enroll(c)["jobs"] == []
    assert c.state()["jobs"][0]["status"] == "CANCELLED_UNDELIVERED"
    assert c.mode() == "SHADOW"
    c.accept_incident(changed)
    assert c.tick("exec2")["jobs_created"] == 0


def test_disarm_suppresses_already_delivered_auto_retries(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    c.accept_incident(incident())
    c.tick("exec")
    assert len(enroll(c)["jobs"]) == 1
    c.disarm()
    assert enroll(c)["jobs"] == []
    assert c.state()["jobs"][0]["status"] == "DELIVERED"


def test_poll_bounded_batch_and_exact_windows_wire_contract(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.policies["win11"]["allowed_ips"] = [f"10.40.0.{i}" for i in range(10, 20)]
    for ip in c.policies["win11"]["allowed_ips"]:
        c.functional_job(
            dict(endpoint_id="win11", action="block_ip", target=ip, purpose="FUNCTIONAL_TEST")
        )
    jobs = enroll(c)["jobs"]
    assert len(jobs) == 8
    assert set(jobs[0]) == {
        "operation_id",
        "endpoint_id",
        "action",
        "target",
        "created_at",
        "expires_at",
        "policy_sha256",
    }
    assert sum(j["status"] == "QUEUED" for j in c.state()["jobs"]) == 2


def test_explicit_no_mutation_receipt_releases_failed_setup_lease(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    body = dict(
        endpoint_id="win11", action="block_ip", target="10.40.0.10", purpose="FUNCTIONAL_TEST"
    )
    job = c.functional_job(body)
    c.receipt(
        "win11",
        dict(
            endpoint_id="win11",
            operation_id=job["operation_id"],
            status="NO_MUTATION",
            detail="rollback task refused before mutation",
            observed_at=time.time(),
        ),
    )
    assert c.functional_job(body)["operation_id"] != job["operation_id"]


def test_unsupported_live_feature_value_cannot_auto_act(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    c.predictor = lambda row: dict(
        probability_malicious=0.99,
        development_prediction=1,
        out_of_distribution_features=["new_destination"],
    )
    c.accept_incident(incident())
    assert c.tick("exec")["jobs_created"] == 0
    assert "outside_development_feature_support" in c.state()["decisions"][0]["reasons"]


def test_internal_network_listener_cannot_use_operator_or_executor_keys(tmp_path):
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    c = engine(tmp_path)
    handler = importlib.import_module("lab_runtime.service").make_handler(c, internal=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        for token in ("o" * 40, "e" * 40, "i" * 40):
            req = urllib.request.Request(
                url + "/v1/operator/arm",
                data=b'{"mode":"LAB_AUTHORIZED"}',
                headers={"Authorization": "Bearer " + token},
            )
            with pytest.raises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(req, timeout=5)
            assert error.value.code == 403
        req = urllib.request.Request(
            url + "/v1/workflow/tick",
            data=b'{"execution_id":"n8n-1"}',
            headers={"Authorization": "Bearer " + "w" * 40},
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            assert json.load(response)["jobs_created"] == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


ACCOUNT_SID = "S-1-5-21-1-2-3-1001"
OTHER_SID = "S-1-5-21-1-2-3-1002"


@pytest.fixture
def account(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    now = time.time()
    c.live = DispatchLiveStub(dict(
        incident=dict(
            incident_id="i-account", asset_id="WIN11-TARGET", family_hint="account",
            feature_schema_version="features-v5-http-v1", features={},
            observation_quality="COMPLETE", context_status="AVAILABLE", review_reasons=[],
            start_time=now - 300, end_time=now, base_severity=5, raw_refs=["wazuh-alert:1"],
        ),
        observed_sources=["windows_security"], account_target_sids=[ACCOUNT_SID],
        quality_status="COMPLETE", snapshot_revision="account-revision-1",
        finalized_at=now, live_transport="FRESH_NATIVE_ARCHIVES",
    ))
    return c


def account_review(control):
    assert control.tick("n8n-account")["jobs_created"] == 0
    return control.review_account({"incident_id": "i-account"})


def approval_request(review):
    return dict(
        incident_id=review["incident_id"], target=ACCOUNT_SID,
        evidence_sha256=review["evidence_sha256"], accept_single_source_risk=True,
    )


@pytest.mark.parametrize("armed", [False, True], ids=["shadow", "armed"])
def test_account_approval_binds_review_and_never_claims_auto(account, armed):
    if armed:
        account.arm()
    review = account_review(account)
    assert review["n8n_execution_id"] == "n8n-account"
    assert review["account_target_sids"] == [ACCOUNT_SID]
    assert review["observed_sources"] == ["windows_security"]
    assert review["probability_malicious"] == 0.99 and review["development_prediction"] == 1
    assert review["base_severity"] == 5
    assert review["risk"] == pytest.approx(0.4 * 0.99 + 0.1 + 0.075 + 0.1 * 5 / 15)
    assert review["risk"] < account.config["risk_floor"]
    assert set(review["reasons"]) >= {
        "account_requires_operator_approval", "risk_below_lab_floor",
        "fewer_than_two_observed_sources",
    }
    assert review["approval_blockers"] == [] and review["requires_risk_acceptance"] is True
    assert account.state()["jobs"] == [] and enroll(account)["jobs"] == []
    body = approval_request(review)
    job = account.approve_account(body)
    assert job["authority"] == "HUMAN_APPROVED"
    assert job["automation_eligible"] is False and job["deployment_eligible"] is False
    assert (job["incident_id"], job["action"], job["target"]) == (
        "i-account", "disable_account", ACCOUNT_SID,
    )
    assert job["approval"]["evidence_sha256"] == review["evidence_sha256"]
    assert job["approval"]["accepted_single_source_risk"] is True
    first, = enroll(account)["jobs"]
    assert first["operation_id"] == job["operation_id"] and first["target"] == ACCOUNT_SID
    assert account.approve_account(body) == job
    assert enroll(account)["jobs"] == [first]
    assert len(account.state()["jobs"]) == 1


def test_account_requires_completed_tick_even_with_exact_digest(account):
    record = account.live.record
    account.accept_incident(record)
    digest = importlib.import_module("lab_runtime.service").digest(record)
    with pytest.raises(ValueError):
        account.review_account(dict(incident_id="i-account"))
    with pytest.raises(ValueError):
        account.approve_account(dict(
            incident_id="i-account", target=ACCOUNT_SID,
            evidence_sha256=digest, accept_single_source_risk=True,
        ))
    assert account.state()["jobs"] == []


@pytest.mark.parametrize(
    "consent", [None, False, "true", 1], ids=["omitted", "false", "text", "int"]
)
def test_account_shortfall_requires_explicit_boolean_consent(account, consent):
    body = approval_request(account_review(account))
    if consent is None:
        del body["accept_single_source_risk"]
    else:
        body["accept_single_source_risk"] = consent
    with pytest.raises(ValueError):
        account.approve_account(body)
    assert account.state()["jobs"] == []


@pytest.mark.parametrize("change", [
    "benign_prediction", "low_probability", "out_of_distribution", "partial", "missing_context",
    "review_reason", "missing_provenance", "wrong_source", "unrecognized_extra_source",
    "two_sources_below_floor", "no_native_sid", "unenrolled_sid", "no_executor", "stale_incident",
])
def test_account_consent_cannot_waive_other_prerequisites(account, change):
    record = account.live.record
    row = record["incident"]
    if change in {"benign_prediction", "low_probability", "out_of_distribution"}:
        account.predictor = lambda data: dict(
            probability_malicious=0.89 if change == "low_probability" else 0.99,
            development_prediction=int(change != "benign_prediction"),
            out_of_distribution_features=["unexpected"] if change == "out_of_distribution" else [],
        )
    elif change == "partial":
        row["observation_quality"] = "PARTIAL"
    elif change == "missing_context":
        row["context_status"] = "UNAVAILABLE"
    elif change == "review_reason":
        row["review_reasons"] = ["live:unproven_native_source"]
    elif change == "missing_provenance":
        record["observed_sources"] = []
    elif change == "wrong_source":
        record["observed_sources"] = ["sysmon", "suricata"]
    elif change == "unrecognized_extra_source":
        record["observed_sources"].append("wazuh")
    elif change == "two_sources_below_floor":
        record["observed_sources"].append("sysmon")
        account.config["risk_floor"] = 0.75
    elif change == "no_native_sid":
        record["account_target_sids"] = []
    elif change == "unenrolled_sid":
        record["account_target_sids"] = [OTHER_SID]
    elif change == "no_executor":
        with account.db:
            account.db.execute("DELETE FROM heartbeats")
    elif change == "stale_incident":
        row["start_time"] -= 601
        row["end_time"] -= 601
    body = approval_request(account_review(account))
    if change == "unenrolled_sid":
        body["target"] = OTHER_SID
    with pytest.raises(ValueError):
        account.approve_account(body)
    assert account.state()["jobs"] == []


def test_account_approval_binds_incident_digest_and_sid_on_every_request(account):
    account.live.record["account_target_sids"].append(OTHER_SID)
    account.policies["win11"]["allowed_account_sids"].append(OTHER_SID)
    body = approval_request(account_review(account))
    with pytest.raises(ValueError):
        account.approve_account({**body, "evidence_sha256": "0" * 64})
    with pytest.raises(ValueError):
        account.approve_account({k: v for k, v in body.items() if k != "evidence_sha256"})
    with pytest.raises(ValueError):
        account.approve_account({**body, "incident_id": "other"})
    assert account.state()["jobs"] == []
    job = account.approve_account(body)
    with pytest.raises(ValueError):
        account.approve_account({**body, "target": OTHER_SID})
    assert [j["operation_id"] for j in account.state()["jobs"]] == [job["operation_id"]]


@pytest.mark.parametrize("stage", ["approval", "first_delivery", "redelivery"])
@pytest.mark.parametrize("change", ["revision", "transport", "late_input"])
def test_account_rechecks_live_snapshot_before_each_dispatch(account, stage, change):
    body = approval_request(account_review(account))
    if stage != "approval":
        job = account.approve_account(body)
        if stage == "redelivery":
            assert enroll(account)["jobs"][0]["operation_id"] == job["operation_id"]
    if change == "revision":
        account.live.record["snapshot_revision"] = "account-revision-2"
    else:
        account.live.reason = (
            "live:dispatch_proof_unavailable"
            if change == "transport"
            else "live:late_input_since_arm"
        )
    if stage == "approval":
        with pytest.raises(ValueError):
            account.approve_account(body)
        assert account.state()["jobs"] == []
    else:
        assert enroll(account)["jobs"] == []
        if change == "transport":
            account.live.reason = None
            assert enroll(account)["jobs"][0]["operation_id"] == job["operation_id"]


def test_account_losing_live_adapter_blocks_approval_and_delivery(account):
    body = approval_request(account_review(account))
    adapter = account.live
    account.live = None
    with pytest.raises(ValueError, match="dispatch_proof_unavailable"):
        account.approve_account(body)
    account.live = adapter
    account.approve_account(body)
    account.live = None
    assert enroll(account)["jobs"] == []


def test_account_busy_live_lock_defers_approval_and_delivery(account):
    import threading

    body = approval_request(account_review(account))
    # A non-reentrant lock allows the test to model another owner's live transaction.
    account.live.lock = threading.Lock()
    account.approval_lock_timeout = 0.2
    with account.live.lock, pytest.raises(ValueError, match="busy_retry"):
        account.approve_account(body)
    assert not account.state()["jobs"]
    job = account.approve_account(body)
    with account.live.lock:
        assert enroll(account)["jobs"] == []
    assert enroll(account)["jobs"][0]["operation_id"] == job["operation_id"]


def test_account_legacy_approval_without_bound_evidence_cannot_deliver(account):
    # This constructs the persisted job format from the previous release.
    account.tick("legacy-workflow")
    with account.db:
        account._new_job("win11", "disable_account", ACCOUNT_SID, "HUMAN_APPROVED",
                         incident_id="i-account")
    assert enroll(account)["jobs"] == []


def test_c2_cannot_use_account_single_source_consent(account):
    account.arm()
    row = incident()
    row["incident"].update(incident_id="i-c2", start_time=time.time(), base_severity=5)
    row.update(quality_status="COMPLETE", observed_sources=["windows_security"])
    account.live.record = row
    assert account.tick("n8n-c2")["jobs_created"] == 0
    decision, = account.state()["decisions"]
    assert decision["reasons"] == ["fewer_than_two_observed_sources", "risk_below_lab_floor"]
    with pytest.raises(ValueError):
        account.review_account({"incident_id": "i-c2"})
    with pytest.raises(ValueError):
        account.approve_account(dict(
            incident_id="i-c2", target=ACCOUNT_SID,
            evidence_sha256=importlib.import_module("lab_runtime.service").digest(row),
            accept_single_source_risk=True,
        ))
    assert enroll(account)["jobs"] == []


def test_failed_receipt_cannot_erase_prior_applied_obligation(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    body = dict(
        endpoint_id="win11", action="block_ip", target="10.40.0.10", purpose="FUNCTIONAL_TEST"
    )
    job = c.functional_job(body)
    receipt = dict(
        endpoint_id="win11",
        operation_id=job["operation_id"],
        observed_at=int(time.time()),
        detail="test OS observation",
    )
    c.receipt("win11", dict(receipt, status="APPLIED"))
    c.receipt("win11", dict(receipt, status="FAILED"))
    assert c.state()["jobs"][0]["status"] == "APPLIED"
    with pytest.raises(ValueError, match="mutation history"):
        c.receipt("win11", dict(receipt, status="NO_MUTATION"))
    with pytest.raises(ValueError, match="lease"):
        c.functional_job(body)


def test_applied_after_no_mutation_disarms_and_restores_lease(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    body = dict(
        endpoint_id="win11", action="block_ip", target="10.40.0.10", purpose="FUNCTIONAL_TEST"
    )
    job = c.functional_job(body)
    receipt = dict(
        endpoint_id="win11",
        operation_id=job["operation_id"],
        observed_at=int(time.time()),
        detail="test OS observation",
    )
    c.receipt("win11", dict(receipt, status="NO_MUTATION"))
    result = c.receipt("win11", dict(receipt, status="APPLIED"))
    assert result["review_required"]
    assert c.mode() == "SHADOW"
    with pytest.raises(ValueError, match="lease"):
        c.functional_job(body)


def test_wazuh_alias_can_map_to_distinct_verified_windows_hostname(tmp_path):
    c = engine(tmp_path / "old")
    config = json.loads(json.dumps(c.config))
    config["state_dir"] = str(tmp_path / "new")
    config["asset_bindings"] = {"win11": ["WAZUH-ENDPOINT-ALIAS"]}
    c = type(c)(
        config,
        predictor=lambda row: dict(probability_malicious=0.99, development_prediction=1),
        live=None,
    )
    enroll(c)  # Actual Windows hostname remains WIN11-TARGET.
    c.arm()
    row = incident()
    row["incident"]["asset_id"] = "WAZUH-ENDPOINT-ALIAS"
    c.accept_incident(row)
    assert c.tick("exec")["jobs_created"] == 1


def test_two_polls_reuse_one_http_connection_without_weakening_roles(tmp_path):
    import http.client
    import threading
    from http.server import ThreadingHTTPServer

    c = engine(tmp_path)
    handler = importlib.import_module("lab_runtime.service").make_handler(c)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        socket = None
        for _ in range(2):
            connection.request(
                "GET", "/v1/operator/state", headers={"Authorization": "Bearer " + "o" * 40}
            )
            response = connection.getresponse()
            assert response.status == 200
            assert json.loads(response.read())["mode"] == "SHADOW"
            assert response.version == 11
            assert connection.sock is not None
            if socket is None:
                socket = connection.sock
            else:
                assert connection.sock is socket
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(5)


class DispatchLiveStub:
    def __init__(self, record):
        import threading
        self.lock = threading.RLock()
        self.record = record
        self.reason = None
        self.calls = []

    def finalize(self, **kwargs):
        self.calls.append(kwargs)
        return [self.record]

    def acknowledge_finalized(self, record):
        return True

    def dispatch_snapshot(self, incident_id, armed_at):
        return (None, self.reason) if self.reason else (self.record, None)

    def status(self):
        return {}


def test_v5_authorized_bounded_and_rechecked_before_delivery(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = time.time()
    c.live = DispatchLiveStub(row)
    assert c.tick("v5")["jobs_created"] == 1
    assert c.live.calls == [{"max_windows": 24, "max_returns": 64}]
    c.live.reason = "live:dispatch_proof_unavailable"
    assert enroll(c)["jobs"] == []
    assert c.state()["jobs"][0]["status"] == "QUEUED"
    c.live.reason = None
    assert len(enroll(c)["jobs"]) == 1


def test_v5_prearm_backlog_cannot_create_job(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = time.time() - 1
    c.live = DispatchLiveStub(row)
    c.arm()
    assert c.tick("v5")["jobs_created"] == 0
    assert "live:incident_precedes_arm" in c.state()["decisions"][0]["reasons"]


def test_v5_changed_closure_before_delivery_revokes(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = time.time()
    c.live = DispatchLiveStub(row)
    assert c.tick("v5")["jobs_created"] == 1
    changed = json.loads(json.dumps(row))
    changed["quality_status"] = "PARTIAL"
    changed["incident"]["observation_quality"] = "PARTIAL"
    changed["incident"]["review_reasons"] = ["live:closure_invalidated"]
    c.live.record = changed
    assert enroll(c)["jobs"] == []
    assert c.mode() == "SHADOW"
    assert c.state()["jobs"][0]["status"] == "CANCELLED_UNDELIVERED"
    assert c.state()["decisions"][0]["disposition"] == "REVOKED_REQUIRES_REVIEW"


def test_v5_late_input_stops_epoch_before_delivery(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = time.time()
    c.live = DispatchLiveStub(row)
    assert c.tick("v5")["jobs_created"] == 1
    c.live.reason = "live:late_input_since_arm"
    assert enroll(c)["jobs"] == []
    assert c.mode() == "SHADOW"
    assert c.state()["jobs"][0]["status"] == "CANCELLED_UNDELIVERED"



def test_v5_temporary_transport_guard_defers_without_consuming_decision(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = time.time()
    c.live = DispatchLiveStub(row)
    c.live.reason = "live:dispatch_proof_unavailable"
    tick = c.tick("blocked")
    assert tick["jobs_created"] == 0 and tick["more_pending_decisions"]
    assert c.state()["decisions"] == []
    c.live.reason = None
    assert c.tick("retry")["jobs_created"] == 1


def test_v5_poll_never_delivers_expired_incident(tmp_path, monkeypatch):
    c = engine(tmp_path)
    current = [time.time()]
    monkeypatch.setattr(time, "time", lambda: current[0])
    enroll(c)
    c.arm()
    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = current[0]
    c.live = DispatchLiveStub(row)
    current[0] += 590
    enroll(c)
    assert c.tick("v5")["jobs_created"] == 1
    current[0] += 11
    assert enroll(c)["jobs"] == []
    assert c.state()["jobs"][0]["status"] == "QUEUED"


def test_v6_overlapping_tick_returns_busy_without_reprocessing(tmp_path):
    c = engine(tmp_path)
    enroll(c)

    c.accept_incident(incident())

    assert c.tick_gate.acquire(blocking=False)

    try:
        result = c.tick("overlapping")

        assert result["status"] == "BUSY"
        assert result["jobs_created"] == 0
        assert result["processed"] == 0
        assert c.state()["decisions"] == []
        assert c.state()["jobs"] == []
    finally:
        c.tick_gate.release()

    result = c.tick("retry")

    assert result["processed"] == 1
    assert result["jobs_created"] == 0

    assert len(c.state()["decisions"]) == 1
    assert c.state()["mode"] == "SHADOW"


def test_v6_busy_live_lock_defers_auto_poll(tmp_path):
    import threading

    c = engine(tmp_path)
    enroll(c)
    c.arm()

    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = time.time()
    c.live = DispatchLiveStub(row)

    assert c.tick("create")["jobs_created"] == 1

    locked = threading.Event()
    release = threading.Event()

    def hold_live():
        with c.live.lock:
            locked.set()
            release.wait(timeout=10)

    worker = threading.Thread(target=hold_live)
    worker.start()

    try:
        assert locked.wait(timeout=5)

        started = time.monotonic()
        result = enroll(c)
        elapsed = time.monotonic() - started

        assert elapsed < 1
        assert result["jobs"] == []
        assert c.state()["jobs"][0]["status"] == "QUEUED"
        assert c.state()["endpoints"]["win11"]["ready"]
    finally:
        release.set()
        worker.join(timeout=5)

    assert not worker.is_alive()
    assert len(enroll(c)["jobs"]) == 1


def test_v6_busy_live_lock_allows_disarm_before_retry(tmp_path):
    import threading

    c = engine(tmp_path)
    enroll(c)
    c.arm()

    row = incident()
    row["quality_status"] = "COMPLETE"
    row["incident"]["start_time"] = time.time()
    c.live = DispatchLiveStub(row)

    assert c.tick("create")["jobs_created"] == 1

    locked = threading.Event()
    release = threading.Event()

    def hold_live():
        with c.live.lock:
            locked.set()
            release.wait(timeout=10)

    worker = threading.Thread(target=hold_live)
    worker.start()

    try:
        assert locked.wait(timeout=5)
        assert enroll(c)["jobs"] == []

        assert c.disarm()["mode"] == "SHADOW"

        assert c.state()["jobs"][0]["status"] == (
            "CANCELLED_UNDELIVERED"
        )
    finally:
        release.set()
        worker.join(timeout=5)

    assert not worker.is_alive()
    assert enroll(c)["jobs"] == []


def test_v6_state_decoding_does_not_hold_control_lock(
    tmp_path, monkeypatch
):
    import threading

    c = engine(tmp_path)
    enroll(c)
    c.accept_incident(incident())
    c.tick("snapshot")

    original = json.loads
    decoding = threading.Event()
    release = threading.Event()
    completed = threading.Event()
    results = []
    errors = []

    def slow_decode(*args, **kwargs):
        if threading.current_thread().name == "state-export":
            decoding.set()
            if not release.wait(timeout=5):
                raise RuntimeError("test release timeout")
        return original(*args, **kwargs)

    monkeypatch.setattr(json, "loads", slow_decode)

    def export():
        try:
            results.append(c.state())
        except Exception as exc:
            errors.append(exc)
        finally:
            completed.set()

    worker = threading.Thread(
        target=export,
        name="state-export",
    )
    worker.start()

    try:
        assert decoding.wait(timeout=5)

        acquired = c.lock.acquire(timeout=1)
        assert acquired

        try:
            assert c.mode() == "SHADOW"
        finally:
            c.lock.release()

        assert not completed.is_set()
    finally:
        release.set()
        worker.join(timeout=5)

    assert not worker.is_alive()
    assert not errors
    assert len(results) == 1
    assert len(results[0]["decisions"]) == 1
    assert results[0]["jobs"] == []
    assert results[0]["mode"] == "SHADOW"


def test_v6_controller_commit_before_ack_is_recoverable(tmp_path):
    c = engine(tmp_path)
    enroll(c)

    record = incident()
    stub = DispatchLiveStub(record)
    c.live = stub

    acknowledgements = []

    def failed_ack(value):
        acknowledgements.append(value)
        raise RuntimeError("injected failure before ACK")

    stub.acknowledge_finalized = failed_ack

    with pytest.raises(RuntimeError, match="before ACK"):
        c.tick("failed-ack")

    with c.lock:
        assert c.db.execute(
            "SELECT count(*) FROM incidents"
        ).fetchone()[0] == 1

    assert len(acknowledgements) == 1
    assert c.state()["jobs"] == []

    c.db.close()

    restarted = type(c)(
        c.config,
        predictor=c.predictor,
        live=stub,
    )

    def successful_ack(value):
        acknowledgements.append(value)
        return True

    stub.acknowledge_finalized = successful_ack

    result = restarted.tick("retry")

    assert result["processed"] == 1
    assert result["jobs_created"] == 0
    assert len(acknowledgements) == 2

    with restarted.lock:
        assert restarted.db.execute(
            "SELECT count(*) FROM incidents"
        ).fetchone()[0] == 1

    assert len(restarted.state()["decisions"]) == 1
    assert restarted.state()["mode"] == "SHADOW"


def test_v6_revoked_incident_is_acknowledged(tmp_path):
    c = engine(tmp_path)
    enroll(c)

    record = incident()
    c.accept_incident(record)

    changed = json.loads(json.dumps(record))
    changed["incident"]["observation_quality"] = "PARTIAL"
    changed["incident"]["review_reasons"] = [
        "live:closure_invalidated"
    ]

    stub = DispatchLiveStub(changed)
    c.live = stub

    acknowledgements = []

    def acknowledge(value):
        acknowledgements.append(value)
        return True

    stub.acknowledge_finalized = acknowledge

    result = c.tick("revocation")

    assert result["jobs_created"] == 0
    assert acknowledgements == [changed]
    assert c.state()["mode"] == "SHADOW"
    assert c.state()["decisions"][0]["disposition"] == (
        "REVOKED_REQUIRES_REVIEW"
    )


def test_adding_approver_credential_keeps_existing_state(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    config = json.loads(json.dumps(c.config))
    config["credentials"]["approver"] = "a" * 40
    reopened = type(c)(config, predictor=c.predictor, live=None)
    assert reopened.authenticate("a" * 40) == ("approver", None)
    # Removing it again also reuses the same state.
    config["credentials"].pop("approver")
    type(c)(config, predictor=c.predictor, live=None)
    # A real policy change still refuses the old state.
    config["probability_floor"] = 0.8
    with pytest.raises(ValueError, match="new state_dir"):
        type(c)(config, predictor=c.predictor, live=None)


def test_revision_of_incident_without_automation_keeps_arm(tmp_path):
    """A late closure change of an incident no automated decision relied on
    revokes that incident only; ARM stays (Suricata flows are routinely late)."""
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    row = incident()
    c.accept_incident(row)
    changed = json.loads(json.dumps(row))
    changed["incident"]["observation_quality"] = "PARTIAL"
    changed["incident"]["review_reasons"] = ["live:closure_invalidated"]
    assert c.accept_incident(changed) is False
    assert c.mode() == "LAB_AUTHORIZED"
    assert c.state()["decisions"][0]["disposition"] == "REVOKED_REQUIRES_REVIEW"
    assert c.last_error == "late_or_conflicting_closure_revoked_incident"
    assert c.tick("exec")["jobs_created"] == 0

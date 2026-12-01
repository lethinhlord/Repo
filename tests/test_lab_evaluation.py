"""Assessment must preserve source/data separation and never turn proposals into actions."""

import hashlib
import json
import sqlite3
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docs/lab-evaluation"))
sys.path.insert(0, str(ROOT / "docs/lab-response"))

from lab_evaluation import benchmark, common  # noqa: E402
from lab_evaluation.__main__ import check_freeze, commitments, main  # noqa: E402
from lab_evaluation.registry import Registry  # noqa: E402


@pytest.fixture
def protocol(tmp_path):
    private = tmp_path / "private"
    private.mkdir()
    policy = {
        "endpoint_id": "lab-win11",
        "hostname": "WIN11-TARGET",
        "allowed_ips": ["10.40.0.10"],
        "allowed_account_sids": [],
        "protected_account_sids": [],
        "protected_ips": ["192.168.58.147"],
        "management": [{"address": "192.168.58.147", "protocol": "TCP", "port": 8443}],
        "ttl_seconds": 300,
        "enabled_actions": ["block_ip", "disable_account", "quarantine"],
    }
    common.save(
        private / "service.json",
        {
            "endpoints": [{"policy": policy}],
            "asset_bindings": {"lab-win11": ["WIN11-TARGET"]},
            "model_sha256": common.MODEL_SHA,
        },
    )
    common.save(private / "sources.yaml", {"windows_source_ips": ["10.20.0.10"]})
    return common.make_protocol(
        private,
        "2026-12-02",
        "2026-12-03",
        "10.20.0.10",
        "10.40.0.10",
        now=datetime(2026, 12, 1, tzinfo=UTC),
    )


def test_plan_balances_disjoint_prospective_days_and_opaque_nonces(protocol):
    assert len(protocol["rows"]) == 32
    for role in ("validation", "locked_test"):
        rows = [row for row in protocol["rows"] if row["role"] == role]
        assert Counter((row["family"], row["label"]) for row in rows) == dict.fromkeys(
            common.STRATA, 4
        )
        for row in rows:
            assert len(row["nonce"]) == 32 and int(row["nonce"], 16) >= 0
            spec = dict(row, windows_ip=protocol["windows_ip"], peer_ip=protocol["peer_ip"])
            common.check_actor_spec(spec)
    assert len({row["nonce"] for row in protocol["rows"]}) == 32
    assert protocol["registered_days"]["validation"] != protocol["registered_days"]["locked_test"]


def test_registry_rejects_protocol_mutation_missing_anchor_and_consumed_opening(protocol, tmp_path):
    root = tmp_path / "ledger"
    registry = Registry(root, protocol, create=True)
    registry.put("TEST_RESERVED", {"cases": {}})
    with pytest.raises(sqlite3.IntegrityError):
        registry.put("TEST_RESERVED", {"cases": {}})
    changed = dict(protocol, rule_severity_threshold=2)
    with pytest.raises(ValueError, match="commitment"):
        Registry(root, changed)
    registry.anchor.unlink()
    with pytest.raises(ValueError, match="missing"):
        Registry(root, protocol)


def test_registry_detects_truncated_tail(protocol, tmp_path):
    registry = Registry(tmp_path / "ledger", protocol, create=True)
    registry.put("TEST_RESERVED", {})
    with registry.db:
        registry.db.execute("DROP TRIGGER no_event_delete")
        registry.db.execute("DELETE FROM events WHERE kind='TEST_RESERVED'")
    with pytest.raises(ValueError, match="tail"):
        Registry(tmp_path / "ledger", protocol)


def overnight(private, **overrides):
    arguments = dict(
        validation_date=None,
        test_date=None,
        windows_ip="10.20.0.10",
        peer_ip="10.40.0.10",
        now=datetime(2026, 12, 1, 13, tzinfo=UTC),
        overnight_until="2026-12-02T07:00:00+07:00",
    )
    return common.make_protocol(private, **(arguments | overrides))


@pytest.mark.parametrize(
    "options",
    [
        {"overnight_until": "2026-12-02T07:00:00"},
        {"overnight_until": "2026-12-01T12:00:00Z"},
        {"validation_date": "2026-12-02", "test_date": "2026-12-03"},
    ],
)
def test_overnight_rejects_ambiguous_or_elapsed_calendar(protocol, tmp_path, options):
    with pytest.raises(ValueError):
        overnight(tmp_path / "private", **options)


def test_overnight_checks_entire_window_and_freeze_boundaries(protocol, tmp_path):
    plan = overnight(tmp_path / "private")
    now, end = (common.instant(plan[k]) for k in ("created_at", "session_end"))
    assert common.utc(end).startswith("2026-12-02T00:00:00")
    assert "registered_days" not in plan
    for role in ("validation", "locked_test"):
        assert Counter(
            (r["family"], r["label"]) for r in plan["rows"] if r["role"] == role
        ) == dict.fromkeys(common.STRATA, 4)
    common.check_bucket(plan, "validation", now + 300)
    common.check_bucket(plan, "locked_test", end - 480, frozen_at=common.utc(now + 600))
    for role, bucket, freeze in (
        ("validation", now - 300, None),
        ("validation", end - 479, None),
        ("locked_test", now + 600, None),
        ("locked_test", now + 600, common.utc(now + 601)),
    ):
        with pytest.raises(ValueError):
            common.check_bucket(plan, role, bucket, frozen_at=freeze)


def test_overnight_cli_can_start_test_immediately_after_freeze(
    protocol, tmp_path, monkeypatch, capsys
):
    import time

    from lab_evaluation import __main__ as cli

    root = tmp_path / "assessment"
    args = ["--workspace", str(root), "--registry", str(tmp_path / "ledger")]
    private = tmp_path / "private"
    monkeypatch.setattr(
        cli,
        "make_protocol",
        lambda unused, *a, **kw: common.make_protocol(
            private, *a, **kw, now=datetime(2026, 12, 1, 13, tzinfo=UTC)
        ),
    )
    main(
        args
        + [
            "plan",
            "--overnight-until",
            "2026-12-02T07:00:00+07:00",
            "--windows-ip",
            "10.20.0.10",
            "--peer-ip",
            "10.40.0.10",
        ]
    )
    capsys.readouterr()
    main(args + ["next"])
    assert "session_end_utc" in json.loads(capsys.readouterr().out)
    plan = common.load(root / "protocol.json")
    ledger = Registry(tmp_path / "ledger", plan)
    with pytest.raises(ValueError, match="freeze"):
        main(args + ["start", "--slot", "T01"])
    freeze_time = common.instant("2026-12-01T17:00:00Z")
    monkeypatch.setattr(time, "time", lambda: freeze_time + 1)
    monkeypatch.setattr(cli, "utc", lambda value=freeze_time: common.utc(value))
    monkeypatch.setattr("lab_evaluation.capture.doctor", lambda *args: {})
    monkeypatch.setattr(cli, "collection_environment", lambda protocol: None)
    monkeypatch.setattr(benchmark, "Predictor", lambda engine: None)
    for row in plan["rows"]:
        if row["role"] != "validation":
            continue
        path = root / "cases" / row["slot"] / "case.json"
        common.save(
            path,
            {
                "slot": row["slot"],
                "opaque_id": row["opaque_id"],
                "actor": {"completed": False},
                "terminal_actor_failure": True,
            },
        )
        ledger.put(
            "CASE:" + row["slot"],
            {"path": str(path.relative_to(root)), "sha256": common.file_hash(path)},
        )
    main(args + ["validate"])
    main(args + ["freeze"])
    main(args + ["start", "--slot", "T01"])
    spec = cli.current_spec(root, ledger, "T01")
    assert spec["bucket_start"] == freeze_time + 300
    for index, row in enumerate(r for r in plan["rows"] if r["role"] == "locked_test"):
        path = root / "cases" / row["slot"] / "case.json"
        common.save(
            path,
            {
                "slot": row["slot"],
                "opaque_id": row["opaque_id"],
                "actor": {"completed": True},
                "terminal_capture_failure": True,
                "bucket_start": spec["bucket_start"] + index * 600,
            },
        )
        ledger.put(
            "CASE:" + row["slot"],
            {"path": str(path.relative_to(root)), "sha256": common.file_hash(path)},
        )
    main(args + ["test", "--open-locked-test-once"])
    report = common.load(root / "results/locked_test.json")
    assert report["observation_bucket_dates_utc"] == ["2026-12-01"]
    assert report["validation_frozen_at"] == common.utc(freeze_time)
    assert report["uncertainty"] == "SMALL_SINGLE_HOST_ONE_SESSION_NO_BETWEEN_DAY_ASSESSMENT"
    with pytest.raises(sqlite3.IntegrityError):
        main(args + ["test", "--open-locked-test-once"])
    assert (
        common.load(root / "results/validation.json")["collection_design"]
        == "SINGLE_SESSION_SEQUENTIAL_HOLDOUT"
    )


def test_registry_event_kind_is_bound_to_consumed_opening(protocol, tmp_path):
    registry = Registry(tmp_path / "ledger", protocol, create=True)
    registry.put("TEST_RESERVED", {})
    with registry.db:
        registry.db.execute("DROP TRIGGER no_event_update")
        registry.db.execute("UPDATE events SET kind='HIDDEN_OPENING' WHERE kind='TEST_RESERVED'")
    with pytest.raises(ValueError, match="chain"):
        Registry(tmp_path / "ledger", protocol)


def test_changed_case_after_test_reservation_cannot_reopen(protocol, tmp_path, monkeypatch):
    monkeypatch.setattr("lab_evaluation.__main__.collection_environment", lambda protocol: None)
    workspace = tmp_path / "data"
    workspace.mkdir()
    common.save(workspace / "protocol.json", protocol)
    registry = Registry(tmp_path / "ledger", protocol, create=True)
    for row in protocol["rows"]:
        path = workspace / "cases" / row["slot"] / "case.json"
        common.save(path, {"slot": row["slot"]})
        registry.put(
            "CASE:" + row["slot"],
            {"path": str(path.relative_to(workspace)), "sha256": common.file_hash(path)},
        )
    report = workspace / "results" / "validation.json"
    common.save(report, {"performance_does_not_control_freeze": True})
    registry.put(
        "VALIDATION_REPORT",
        {"path": str(report.relative_to(workspace)), "sha256": common.file_hash(report)},
    )
    arguments = ["--workspace", str(workspace), "--registry", str(tmp_path / "ledger")]
    main(arguments + ["freeze"])
    changed = workspace / "cases" / "T01" / "case.json"
    changed.write_text('{"edited":true}')
    monkeypatch.setattr(benchmark, "Predictor", lambda engine: None)
    with pytest.raises(ValueError, match="integrity"):
        main(arguments + ["test", "--open-locked-test-once"])
    assert Registry(tmp_path / "ledger", protocol).get("TEST_RESERVED")
    with pytest.raises(sqlite3.IntegrityError):
        main(arguments + ["test", "--open-locked-test-once"])


def test_freeze_missing_report_and_partial_quota_are_not_accepted(protocol, tmp_path):
    registry = Registry(tmp_path / "ledger", protocol, create=True)
    with pytest.raises(ValueError, match="every registered"):
        commitments(registry, protocol, "validation")
    with pytest.raises(ValueError, match="freeze"):
        check_freeze(tmp_path, registry, protocol)


def test_metrics_report_candidate_errors_separately_from_actual_farr():
    rows = []
    for label, candidate in ((0, True), (1, True), (1, False)):
        rows.append(
            {
                "available": True,
                "family": "c2",
                "label": label,
                "systems": {
                    name: {
                        "prediction": int(candidate),
                        "score": 0.9 if candidate else 0.1,
                        "candidate": candidate,
                    }
                    for name in ("A", "B", "C")
                },
            }
        )
    rows.append({"available": False, "family": "c2", "label": 0, "systems": {}})
    result = benchmark.metrics(rows, "B")
    assert result["n_registered"] == 4 and result["n_scored"] == 3
    assert result["coverage"] == 0.75
    assert result["false_candidate_fraction"] == 0.5
    assert result["actual_farr"] is None and result["actual_containment_rate"] is None
    for row in rows[:3]:
        row["systems"]["B"]["prediction"] = 0
        row["systems"]["B"]["candidate"] = False
    result = benchmark.metrics(rows, "B")
    assert result["precision"] is None and result["false_candidate_fraction"] is None


def test_failed_actor_remains_visible_without_replaying_or_inference(protocol, monkeypatch):
    monkeypatch.setattr(
        benchmark, "replay", lambda row: pytest.fail("failed actor is not a scored incident")
    )
    result = benchmark.assess(
        {"terminal_actor_failure": True, "actor": {"completed": False}},
        protocol["rows"][0],
        protocol,
        lambda row: pytest.fail("inference"),
    )
    assert result["available"] is False and result["reason"] == "ACTOR_FAILED"


def test_proposed_has_no_dispatch_path_and_preserves_account_human_policy(protocol):
    record = {
        "incident": {
            "incident_id": "synthetic",
            "asset_id": "WIN11-TARGET",
            "feature_schema_version": "features-v5-http-v1",
            "observation_quality": "COMPLETE",
            "context_status": "AVAILABLE",
            "review_reasons": [],
            "end_time": "2026-12-02T00:00:00+00:00",
            "family_hint": "account",
            "features": {},
            "base_severity": 5,
        },
        "observed_sources": ["windows_security"],
        "transport_proof": {"eof": True},
    }

    def predictor(row):
        assert set(row) == {"family", "features"}
        return {"probability_malicious": 0.99, "development_prediction": 1}

    decision = benchmark.proposed(
        record,
        {"endpoint_ready": True},
        protocol,
        predictor,
        common.instant("2026-12-02T00:00:10+00:00"),
    )
    assert decision["actual_action_executed"] is False
    assert decision["policy_candidate_if_armed"] is False
    assert "account_requires_operator_approval" in decision["reasons"]
    assert record["incident"]["end_time"] == "2026-12-02T00:00:00+00:00"


def test_native_replay_rejects_corrupted_occurrence_before_predicting():
    case = {"raw": [{"raw_json": "{}", "digest": "wrong", "alert_id": "old", "occurrence": "x:1"}]}
    with pytest.raises(ValueError, match="digest"):
        benchmark.replay(case)


def test_windows_and_kali_actor_exports_do_not_encode_labels_in_http_arguments():
    script = (ROOT / "docs/lab-evaluation/Invoke-EvaluationHttp.ps1").read_text()
    assert "run=$RunNonce" in script and "label=" not in script
    assert "file:///C:/Windows/win.ini" in script and "--rate" in script
    assert "Get-FileHash -LiteralPath $PSCommandPath" in script
    account = (ROOT / "docs/lab-evaluation/lab_evaluation/account_actor.py").read_text()
    assert "getpass.getpass" in account and "ntlmFallback=False" in account
    assert "GetNetworkCredential" not in account
    assert script.index("$clock.Restart()") > script.index("while ([DateTimeOffset]")
    assert "Get-NetIPAddress" in script and "$env:COMPUTERNAME" in script


def test_complete_failed_cohort_is_not_reported_as_success(protocol, tmp_path, monkeypatch):
    monkeypatch.setattr("lab_evaluation.__main__.collection_environment", lambda protocol: None)
    workspace = tmp_path / "data"
    workspace.mkdir()
    common.save(workspace / "protocol.json", protocol)
    registry = Registry(tmp_path / "ledger", protocol, create=True)
    for row in protocol["rows"]:
        path = workspace / "cases" / row["slot"] / "case.json"
        common.save(
            path,
            {
                "slot": row["slot"],
                "opaque_id": row["opaque_id"],
                "terminal_actor_failure": True,
                "actor": {"completed": False},
            },
        )
        registry.put(
            "CASE:" + row["slot"],
            {"path": str(path.relative_to(workspace)), "sha256": common.file_hash(path)},
        )
    monkeypatch.setattr(
        benchmark,
        "Predictor",
        lambda engine: None,
    )
    arguments = ["--workspace", str(workspace), "--registry", str(tmp_path / "ledger")]
    main(arguments + ["validate"])
    main(arguments + ["freeze"])
    main(arguments + ["test", "--open-locked-test-once"])
    main(arguments + ["check"])
    report = common.load(workspace / "results/locked_test.json")
    assert len(report["records"]) == 16
    assert report["assessment_status"] == "INCOMPLETE_COVERAGE_REQUIRES_DISCLOSURE"
    assert report["families"]["c2"]["C"]["coverage"] == 0
    assert report["actual_actions_executed"] == 0 and report["actual_farr"] is None
    assert (workspace / "results/locked_test-metrics.csv").is_file()
    assert (workspace / "results/locked_test-cases.csv").is_file()
    with pytest.raises(sqlite3.IntegrityError):
        main(arguments + ["test", "--open-locked-test-once"])
    # A derived CSV is committed too; deletion cannot masquerade as a complete bundle.
    (workspace / "results/locked_test-cases.csv").unlink()
    with pytest.raises(FileNotFoundError):
        main(arguments + ["check"])


def test_successful_actor_cannot_be_replaced_as_technical_retry(protocol, tmp_path):
    workspace = tmp_path / "data"
    workspace.mkdir()
    common.save(workspace / "protocol.json", protocol)
    registry = Registry(tmp_path / "ledger", protocol, create=True)
    slot = protocol["rows"][0]
    spec = dict(slot, attempt=1)
    path = workspace / "exports/start.json"
    common.save(path, spec)
    registry.put(
        "START:" + slot["slot"] + ":1",
        {"path": "exports/start.json", "sha256": common.file_hash(path)},
    )
    common.save(workspace / "actor.json", {"nonce": slot["nonce"], "completed": True})
    with pytest.raises(ValueError, match="actual failed"):
        main(
            [
                "--workspace",
                str(workspace),
                "--registry",
                str(tmp_path / "ledger"),
                "actor-failed",
                "--slot",
                slot["slot"],
                "--actor",
                "actor.json",
            ]
        )


@pytest.mark.parametrize("change", ["protected", "heartbeat", "ood", "partial", "transport"])
def test_c_safety_projection_cannot_override_native_guards(protocol, change):
    record = {
        "incident": {
            "incident_id": "native",
            "asset_id": "WIN11-TARGET",
            "feature_schema_version": "features-v5-http-v1",
            "observation_quality": "COMPLETE",
            "context_status": "AVAILABLE",
            "review_reasons": [],
            "end_time": "2026-12-02T00:00:00Z",
            "family_hint": "c2",
            "features": {},
            "base_severity": 7,
            "indicator": "10.40.0.10",
            "indicator_attribution": {
                "destination": "10.40.0.10",
                "history_known": True,
                "evidence_refs": ["native:1"],
            },
        },
        "observed_sources": ["sysmon", "suricata"],
        "transport_proof": {"eof": True},
    }

    def predictor(row):
        return {
            "probability_malicious": 0.99,
            "development_prediction": 1,
            "out_of_distribution_features": ["tcp_count"] if change == "ood" else [],
        }

    if change == "protected":
        protocol["policy"]["protected_ips"].append("10.40.0.10")
    if change == "partial":
        record["incident"]["observation_quality"] = "PARTIAL"
    if change == "transport":
        record["transport_proof"]["eof"] = False
    decision = benchmark.proposed(
        record,
        {"endpoint_ready": change != "heartbeat"},
        protocol,
        predictor,
        common.instant("2026-12-02T00:00:10Z"),
    )
    assert decision["policy_candidate_if_armed"] is False and decision["reasons"]


def test_capture_uses_database_copies_and_replays_native_occurrences(
    protocol, tmp_path, monkeypatch
):
    from lab_evaluation import capture
    from lab_runtime.live import LiveAdapter
    from test_lab_live import raw_event

    from ml.context import build_baseline
    from ml.feature_pipeline import _collection_config

    start = common.instant("2026-11-28T00:00:00Z")
    current = [start + 20]
    monkeypatch.setattr(capture.time, "time", lambda: current[0])
    private = tmp_path / "capture-private"
    private.mkdir()
    source_config = _collection_config()
    protocol["sources"] = source_config
    common.save(private / "sources.yaml", source_config)
    protocol["source_config_sha256"] = common.file_hash(private / "sources.yaml")
    enrollment = raw_event("2026-11-28T00:00:10Z")
    enrollment["data"]["win"]["eventdata"]["targetUserName"] = "datn_lab01"
    native_bytes = (json.dumps(enrollment) + "\n").encode()
    baseline = build_baseline(
        [enrollment],
        revision="test-only",
        captured_at=datetime.fromtimestamp(start + 20, UTC),
        valid_until=datetime.fromtimestamp(start + 1200, UTC),
        source_capture_sha256=hashlib.sha256(native_bytes).hexdigest(),
        windows_agent_name="WIN11-TARGET",
    )
    common.save(private / "context-baseline.json", baseline.model_dump(mode="json"))
    captures = private / "context-captures"
    captures.mkdir()
    (captures / (baseline.source_capture_sha256 + ".jsonl")).write_bytes(native_bytes)
    monkeypatch.setenv("CONTEXT_BASELINE_PATH", str(private / "context-baseline.json"))
    adapter = LiveAdapter(tmp_path / "original-live", clock=lambda: current[0])
    records = []
    for index, event in enumerate(("4625", "4624", "4624")):
        raw = raw_event(f"2026-11-28T00:05:{15 + index * 2:02}Z", event_id=event)
        raw["data"]["win"]["eventdata"]["targetUserName"] = "datn_lab01"
        records.append({"offset": index * 100, "raw": raw})
    current[0] = start + 330
    stream = "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc"
    adapter.ingest({"stream_id": stream, "records": records})
    current[0] = start + 680
    adapter.transport(
        {
            "stream_id": stream,
            "started_at": start + 20,
            "observed_at": current[0],
            "offset": 1000,
            "healthy": True,
            "eof": True,
        }
    )
    control = tmp_path / "control.sqlite3"
    with sqlite3.connect(control) as db:
        db.execute("CREATE TABLE original(value)")
        db.execute("INSERT INTO original VALUES ('unchanged')")
    databases = (control, adapter.path, adapter.features.path)
    original_hashes = [common.file_hash(p) for p in databases]
    monkeypatch.setattr(
        capture, "context", lambda private, protocol: ({"endpoint_ready": True}, databases)
    )
    monkeypatch.setattr(capture, "verify_engine", lambda engine: None)
    spec = {
        "slot": "V01",
        "opaque_id": "unit-only",
        "nonce": "a" * 32,
        "bucket_start": start + 300,
        "not_before": start + 315,
        "must_start_by": start + 360,
        "windows_ip": "10.20.0.10",
        "peer_ip": "10.40.0.10",
        "profile": common.schedule("account", 0, 0, "validation"),
    }
    actor = tmp_path / "actor.json"
    common.save(
        actor,
        {
            "nonce": spec["nonce"],
            "completed": True,
            "started_at": common.utc(start + 315),
            "ended_at": common.utc(start + 330),
            "requests": [
                {"user": a.split(":")[0], "actual": a.split(":")[1]}
                for a in spec["profile"]["actions"]
            ],
        },
    )
    workspace = tmp_path / "captured"
    workspace.mkdir()
    receipt = capture.capture_case(private, protocol, spec, actor, None, workspace, ROOT)
    assert [common.file_hash(p) for p in databases] == original_hashes
    case = common.load(workspace / receipt["path"])
    assert len(case["raw"]) == 3 and case["model_executed"] is False
    assert benchmark.replay(case)["ordered_vector"] == case["record"]["ordered_vector"]
    case["core"][0]["event_timestamp"] += 1
    with pytest.raises(ValueError, match="timestamp"):
        benchmark.replay(case)


@pytest.mark.parametrize("active", [False, True])
def test_context_rotation_retains_original_state_control_and_all_policy(
    protocol, tmp_path, monkeypatch, active
):
    from contextlib import closing

    from lab_evaluation.rotate_context import rotate
    from test_lab_live import raw_event

    from ml.context import build_baseline

    private = tmp_path / "rotation-private"
    old = private / "state/old"
    old.mkdir(parents=True)
    with closing(sqlite3.connect(old / "control.sqlite3")) as db:
        db.executescript(
            "CREATE TABLE settings(key,value); INSERT INTO settings VALUES ('mode','SHADOW'); "
            "CREATE TABLE jobs(status); CREATE TABLE audit(event); "
            "INSERT INTO audit VALUES ('HISTORICAL_PROOF');"
        )
        if active:
            db.execute("INSERT INTO jobs VALUES ('APPLIED')")
        db.commit()
    before = common.file_hash(old / "control.sqlite3")
    config = {
        "state_dir": "/state/old",
        "model_sha256": common.MODEL_SHA,
        "policy_unchanged": protocol["policy"],
        "credentials": {"private": "unit-secret-never-export"},
    }
    common.save(private / "service.json", config)
    common.save(private / "context-baseline.json", {"old_preserved": True})
    staged = private / "staged/context-baseline.json"
    staged.parent.mkdir()
    raw = raw_event("2026-12-02T00:00:00Z")
    native = (json.dumps(raw) + "\n").encode()
    now = common.instant("2026-12-02T00:00:20Z")
    baseline = build_baseline(
        [raw],
        revision="fresh-native-enrollment",
        captured_at=datetime.fromtimestamp(now, UTC),
        valid_until=datetime.fromtimestamp(now + 24 * 3600, UTC),
        source_capture_sha256=hashlib.sha256(native).hexdigest(),
        windows_agent_name="WIN11-TARGET",
    )
    common.save(staged, baseline.model_dump(mode="json"))
    captures = staged.parent / "context-captures"
    captures.mkdir()
    (captures / (baseline.source_capture_sha256 + ".jsonl")).write_bytes(native)
    monkeypatch.setattr("time.time", lambda: now)
    if active:
        with pytest.raises(ValueError, match="unsettled"):
            rotate(private, staged, service_stopped=True)
        assert common.load(private / "service.json") == config
        assert not (private / "context-backups").exists()
    else:
        result = rotate(private, staged, service_stopped=True)
        updated = common.load(private / "service.json")
        assert updated == dict(config, state_dir="/state/" + result["new_state"])
        with (
            closing(sqlite3.connect(old / "control.sqlite3")) as original,
            closing(
                sqlite3.connect(private / "state" / result["new_state"] / "control.sqlite3")
            ) as copied,
        ):
            assert list(original.iterdump()) == list(copied.iterdump())
        assert common.file_hash(private / "context-baseline.json") == common.file_hash(staged)
        assert "credentials" not in result
        assert not (private / "state" / result["new_state"] / "live").exists()
    assert common.file_hash(old / "control.sqlite3") == before


@pytest.mark.parametrize(
    "fault", [None, "new-decision", "stale-heartbeat", "pending", "changed-floor"]
)
def test_collection_guard_rejects_prediction_leak_and_unready_transport(
    protocol, tmp_path, monkeypatch, fault
):
    from contextlib import closing

    from lab_evaluation.capture import context

    private = tmp_path / "private"
    config = common.load(private / "service.json")
    state = tmp_path / "native-state"
    (state / "live").mkdir(parents=True)
    config["state_dir"] = str(state)
    if fault == "changed-floor":
        config["probability_floor"] = 0.1
    (private / "service.json").write_bytes(common.canonical(config))
    now = common.instant(protocol["created_at"]) + 100
    monkeypatch.setattr("time.time", lambda: now)
    with closing(sqlite3.connect(state / "control.sqlite3")) as db:
        db.executescript(
            "CREATE TABLE settings(key,value); INSERT INTO settings VALUES ('mode','SHADOW'); "
            "CREATE TABLE jobs(status); CREATE TABLE audit(event,at); "
            "CREATE TABLE heartbeats(endpoint,at);"
        )
        db.execute(
            "INSERT INTO heartbeats VALUES (?,?)",
            (protocol["endpoint_id"], now - (61 if fault == "stale-heartbeat" else 0)),
        )
        if fault == "new-decision":
            db.execute("INSERT INTO audit VALUES ('DECISION',?)", (now - 1,))
        db.commit()
    with closing(sqlite3.connect(state / "live/live.sqlite3")) as db:
        db.executescript("CREATE TABLE raw_events(status); CREATE TABLE metadata(key,value);")
        db.execute(
            "INSERT INTO metadata VALUES ('transport',?)",
            (json.dumps({"healthy": True, "eof": True, "observed_at": now}),),
        )
        if fault == "pending":
            db.execute("INSERT INTO raw_events VALUES ('PENDING')")
        db.commit()
    protocol["source_config_sha256"] = common.file_hash(private / "sources.yaml")
    if fault:
        with pytest.raises(ValueError):
            context(private, protocol)
    else:
        result, _ = context(private, protocol)
        assert result["endpoint_ready"] and result["mode"] == "SHADOW"

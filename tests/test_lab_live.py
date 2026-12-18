import base64
import hashlib
import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docs/lab-response"))


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "docs/lab-response/lab_runtime" / filename
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def live():
    return load_module("lab_runtime.lab_live_test", "live.py")


def raw_event(timestamp, native_id="collision", event_id="4624"):
    return {
        "id": native_id,
        "timestamp": timestamp,
        "rule": {"id": "67023", "level": 7},
        "agent": {"id": "001", "name": "WIN11-TARGET"},
        "location": "Security",
        "data": {
            "win": {
                "system": {
                    "eventID": event_id,
                    "systemTime": timestamp,
                    "providerName": "Microsoft-Windows-Security-Auditing",
                    "channel": "Security",
                },
                "eventdata": {
                    "targetUserName": "labuser",
                    "targetUserSid": "S-1-5-21-1-2-3-1001",
                    "ipAddress": "10.40.0.10",
                    "logonType": "3",
                },
            }
        },
    }


def transport_mark(adapter, start, observed, *, healthy=True, eof=True):
    return adapter.transport(
        {
            "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
            "started_at": start + 20,
            "observed_at": observed,
            "offset": 500,
            "healthy": healthy,
            "eof": eof,
        }
    )


@pytest.fixture
def enrolled_live(live, tmp_path, monkeypatch):
    from ml.context import build_baseline

    start = datetime(2026, 11, 28, tzinfo=UTC).timestamp()
    current = [start + 20]
    monkeypatch.setattr("api.app.feature_state.time.time", lambda: current[0])
    enrollment = (json.dumps(raw_event("2026-11-28T00:00:10Z")) + "\n").encode()
    snapshot = build_baseline(
        [json.loads(enrollment)],
        revision="live-test-baseline",
        captured_at=datetime.fromtimestamp(start + 20, UTC),
        valid_until=datetime.fromtimestamp(start + 1200, UTC),
        source_capture_sha256=hashlib.sha256(enrollment).hexdigest(),
        windows_agent_name="WIN11-TARGET",
    )
    baseline_path = tmp_path / "context-baseline.json"
    baseline_path.write_text(snapshot.model_dump_json())
    captures = tmp_path / "context-captures"
    captures.mkdir()
    (captures / f"{snapshot.source_capture_sha256}.jsonl").write_bytes(enrollment)
    monkeypatch.setenv("CONTEXT_BASELINE_PATH", str(baseline_path))
    adapter = live.LiveAdapter(tmp_path / "state", clock=lambda: current[0])
    current[0] = start + 330
    adapter.ingest(
        {
            "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
            "records": [{"offset": 0, "raw": raw_event("2026-11-28T00:05:10Z")}],
        }
    )
    return adapter, current, start


def test_first_closure_failure_produces_persistent_review(enrolled_live, monkeypatch):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])

    def unavailable(*args, **kwargs):
        raise RuntimeError("injected first closure failure")

    monkeypatch.setattr(adapter.features, "finalize_window", unavailable)
    records = adapter.finalize()
    assert len(records) == 1
    record = records[0]
    assert record["quality_status"] == "PARTIAL"
    assert record["incident"]["observation_quality"] == "PARTIAL"
    assert "live:closure_invalidated" in record["incident"]["review_reasons"]
    assert record["incident"]["raw_refs"]
    assert record["closure_error"] == "injected first closure failure"
    assert adapter.finalize() == records


def test_archived_closure_survives_raw_retention_and_restart(enrolled_live, live, monkeypatch):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    original = adapter.finalize()
    assert original[0]["quality_status"] == "COMPLETE"
    current[0] = start + 90_000

    def expired(*args, **kwargs):
        raise AssertionError("an archived window must not be re-closed after retention")

    monkeypatch.setattr(adapter.features, "finalize_window", expired)
    assert adapter.finalize() == original
    restarted = live.LiveAdapter(adapter.root, clock=lambda: current[0])
    monkeypatch.setattr(restarted.features, "finalize_window", expired)
    assert restarted.finalize() == original


def test_overdue_first_close_is_review_once_and_never_complete(enrolled_live, monkeypatch):
    adapter, current, start = enrolled_live
    current[0] = start + 90_000
    records = adapter.finalize()
    assert len(records) == 1
    assert records[0]["quality_status"] == "PARTIAL"
    assert "retention" in records[0]["closure_error"]

    def no_second_close(*args, **kwargs):
        raise AssertionError("archived failed closure should remain an immutable review")

    monkeypatch.setattr(adapter.features, "finalize_window", no_second_close)
    assert adapter.finalize() == records


def test_close_waits_for_watermark_and_restart_does_not_duplicate(enrolled_live, live):
    adapter, current, start = enrolled_live
    current[0] = start + 659
    assert adapter.finalize() == []
    restarted = live.LiveAdapter(adapter.root, clock=lambda: current[0])
    assert restarted.finalize() == []
    current[0] = start + 661
    transport_mark(restarted, start, current[0])
    result = restarted.finalize()
    assert len(result) == 1
    assert result[0]["quality_status"] == "COMPLETE"
    assert restarted.finalize() == result


def test_transport_watermark_postpones_close_then_fails_closed(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    assert adapter.finalize() == []
    transport_mark(adapter, start, current[0], eof=False)
    assert adapter.finalize() == []
    current[0] = start + 691
    records = adapter.finalize()
    assert len(records) == 1
    assert records[0]["quality_status"] == "PARTIAL"
    assert "live:transport_watermark_unproven" in records[0]["incident"]["review_reasons"]
    transport_mark(adapter, start, current[0])
    assert adapter.finalize()[0]["quality_status"] == "PARTIAL"


def test_transport_gap_in_bucket_revokes_even_after_restart(enrolled_live, live):
    adapter, current, start = enrolled_live
    current[0] = start + 500
    transport_mark(adapter, start, current[0])
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    records = adapter.finalize()
    assert records[0]["quality_status"] == "PARTIAL"
    assert "live:transport_gap" in records[0]["incident"]["review_reasons"]
    restarted = live.LiveAdapter(adapter.root, clock=lambda: current[0])
    assert restarted.finalize() == records


def test_later_transport_outage_does_not_revoke_closed_healthy_bucket(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    records = adapter.finalize()
    assert records[0]["quality_status"] == "COMPLETE"
    current[0] = start + 800
    assert adapter.finalize() == records
    transport_mark(adapter, start, current[0], healthy=False, eof=False)
    assert adapter.finalize() == records


def test_transport_rejects_backwards_cursor(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    body = dict(adapter.status()["transport"]["latest"], offset=499)
    with pytest.raises(ValueError, match="cursor"):
        adapter.transport(body)
    assert adapter.finalize()[0]["quality_status"] == "COMPLETE"


def test_native_stream_identity_and_coverage_start_are_required(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    body = {
        "stream_id": "a0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "started_at": start + 400,
        "observed_at": current[0],
        "offset": 500,
        "healthy": True,
        "eof": True,
    }
    adapter.transport(body)
    assert adapter.finalize() == []
    current[0] = start + 691
    assert adapter.finalize()[0]["quality_status"] == "PARTIAL"


def test_explicit_source_error_after_close_preserves_original_proof(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 659
    transport_mark(adapter, start, current[0])
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    first = adapter.finalize()[0]
    assert first["quality_status"] == "COMPLETE"
    # An unhealthy report names the last proven observation. A gap beginning
    # strictly after the original close cannot invalidate that earlier window.
    current[0] = start + 662
    transport_mark(adapter, start, current[0], healthy=False, eof=False)
    assert adapter.finalize()[0] == first


@pytest.mark.parametrize(
    "field,value",
    [
        ("providerName", None),
        ("providerName", "Unrelated-Provider"),
        ("channel", None),
        ("channel", "Application"),
    ],
)
def test_missing_or_wrong_native_source_never_claims_complete(enrolled_live, field, value):
    adapter, current, start = enrolled_live
    raw = raw_event("2026-11-28T00:05:20Z", native_id="bad-native-source")
    if value is None:
        del raw["data"]["win"]["system"][field]
    else:
        raw["data"]["win"]["system"][field] = value
    adapter.ingest(
        {
            "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
            "records": [{"offset": 1000, "raw": raw}],
        }
    )
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    result = adapter.finalize()[0]
    assert result["quality_status"] == "PARTIAL"
    assert "live:unproven_native_source" in result["incident"]["review_reasons"]
    assert result["observed_sources"] == []
    assert result["account_target_sids"] == []


def test_provider_and_channel_namespace_match_ignores_case(enrolled_live):
    adapter, current, start = enrolled_live
    raw = raw_event("2026-11-28T00:05:20Z", native_id="native-case")
    raw["data"]["win"]["system"].update(
        providerName="microsoft-windows-security-auditing",
        channel="SECURITY",
    )
    adapter.ingest(
        {
            "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
            "records": [{"offset": 1000, "raw": raw}],
        }
    )
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    result = adapter.finalize()[0]
    assert result["quality_status"] == "COMPLETE"
    assert result["observed_sources"] == ["windows_security"]


def test_unproven_lifecycle_is_retained_without_becoming_cached_process_proof(enrolled_live):
    adapter, current, start = enrolled_live
    raw = raw_event("2026-11-28T00:05:20Z", native_id="fake-lifecycle", event_id="1")
    result = adapter.ingest(
        {
            "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
            "records": [{"offset": 1000, "raw": raw}],
        }
    )
    assert result["accepted"] == 1  # Acknowledged durable raw receipt precedes derivation.
    with adapter.connection() as db:
        row = db.execute("SELECT status,error FROM raw_events WHERE occurrence LIKE '%:1000'")
        assert tuple(row.fetchone()) == ("QUARANTINED", "live:unproven_native_source")
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    assert adapter.finalize()[0]["quality_status"] == "PARTIAL"


def test_baseline_without_native_provider_cannot_authorize_complete(
    enrolled_live,
    live,
    tmp_path,
):
    from ml.context import build_baseline

    _, current, start = enrolled_live
    raw = raw_event("2026-11-28T00:00:10Z")
    del raw["data"]["win"]["system"]["providerName"]
    capture = (json.dumps(raw) + "\n").encode()
    snapshot = build_baseline(
        [raw],
        revision="unproven-native-baseline",
        captured_at=datetime.fromtimestamp(start + 20, UTC),
        valid_until=datetime.fromtimestamp(start + 1200, UTC),
        source_capture_sha256=hashlib.sha256(capture).hexdigest(),
        windows_agent_name="WIN11-TARGET",
    )
    (tmp_path / "context-baseline.json").write_text(snapshot.model_dump_json())
    (tmp_path / "context-captures" / f"{snapshot.source_capture_sha256}.jsonl").write_bytes(capture)
    current[0] = start + 20
    adapter = live.LiveAdapter(tmp_path / "unproven-state", clock=lambda: current[0])
    assert adapter.status()["baseline_verified"] is False
    assert adapter.status()["baseline_error"] == "live:invalid_enrollment_native_provenance"
    current[0] = start + 330
    adapter.ingest(
        {
            "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
            "records": [{"offset": 0, "raw": raw_event("2026-11-28T00:05:10Z")}],
        }
    )
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    record = adapter.finalize()[0]
    assert record["quality_status"] == "PARTIAL"
    assert "live:invalid_enrollment_native_provenance" in record["incident"]["review_reasons"]


def test_signature_preserves_64bit_integer_and_consumes_nonce(live, tmp_path):
    batch = {
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [
            {"offset": 0, "raw": {"flow_id": 18446744073709551614}},
        ],
    }
    signed = live.sign_envelope(batch, "s" * 64, now=1000)
    assert live.verify_envelope(signed, "s" * 64, tmp_path / "auth.db", now=1000) == batch
    with pytest.raises(ValueError, match="nonce"):
        live.verify_envelope(signed, "s" * 64, tmp_path / "auth.db", now=1000)
    forged = dict(signed, nonce="a" * 32)
    with pytest.raises(ValueError, match="signature"):
        live.verify_envelope(forged, "s" * 64, tmp_path / "auth.db", now=1000)
    with pytest.raises(ValueError, match="timestamp"):
        live.verify_envelope(
            live.sign_envelope(batch, "s" * 64, now=900), "s" * 64, tmp_path / "auth.db", now=1000
        )


def test_signed_two_megabyte_batch_is_accepted_without_numeric_conversion(live, tmp_path):
    batch = {"records": [{"payload": "a" * 1_999_900, "flow_id": 18446744073709551614}]}
    assert len(live.canonical(batch)) <= live.MAX_BODY
    signed = live.sign_envelope(batch, "s" * 64, now=1000)
    assert len(live.canonical(signed)) > 2 * 1024 * 1024
    assert live.verify_envelope(signed, "s" * 64, tmp_path / "nonces.db", now=1000) == batch


def test_collision_occurrences_are_distinct_and_retry_is_idempotent(live, tmp_path, monkeypatch):
    start = datetime(2026, 11, 28, tzinfo=UTC).timestamp()
    monkeypatch.setattr("api.app.feature_state.time.time", lambda: start + 330)
    adapter = live.LiveAdapter(tmp_path, clock=lambda: start + 330)
    batch = {
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [
            {"offset": 0, "raw": raw_event("2026-11-28T00:05:10Z")},
            {"offset": 101, "raw": raw_event("2026-11-28T00:05:11Z", event_id="4625")},
        ],
    }
    assert adapter.ingest(batch)["accepted"] == 2
    assert adapter.ingest(batch)["duplicates"] == 2
    restarted = live.LiveAdapter(tmp_path, clock=lambda: start + 330)
    assert restarted.ingest(batch)["duplicates"] == 2
    changed = json.loads(json.dumps(batch))
    changed["records"][0]["raw"]["data"]["win"]["eventdata"]["targetUserName"] = "other"
    with pytest.raises(ValueError, match="conflicting"):
        adapter.ingest(changed)
    with adapter.connection() as db:
        assert db.execute("SELECT count(*) FROM raw_events").fetchone()[0] == 2
        assert len({r[0] for r in db.execute("SELECT alert_id FROM raw_events")}) == 2


def test_stale_native_events_are_retained_but_never_enter_feature_store(
    live, tmp_path, monkeypatch
):
    start = datetime(2026, 11, 28, tzinfo=UTC).timestamp()
    monkeypatch.setattr("api.app.feature_state.time.time", lambda: start + 1000)
    adapter = live.LiveAdapter(tmp_path, clock=lambda: start + 1000)
    result = adapter.ingest(
        {
            "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
            "records": [
                {"offset": 0, "raw": raw_event("2026-11-28T00:00:10Z")},
            ],
        }
    )
    assert result["quarantined"] == 1
    assert result["accepted"] == 0
    assert adapter.finalize() == []
    with adapter.connection() as db:
        assert db.execute("SELECT status FROM raw_events").fetchone()[0] == "QUARANTINED"


def test_unsigned_or_invalid_json_never_passes(live, tmp_path):
    envelope = live.sign_envelope({"x": 1}, "s" * 64, now=1000)
    envelope["body_b64"] = base64.b64encode(b'{"x":NaN}').decode()
    with pytest.raises(ValueError):
        live.verify_envelope(envelope, "s" * 64, tmp_path / "auth.db", now=1000)


def test_forwarder_initial_tail_partial_line_and_retry_spool(tmp_path):
    forward = load_module("lab_runtime.lab_forward_test", "forwarder.py")
    archives = tmp_path / "archives.json"
    archives.write_bytes(b'{"old":1}\n{"part')
    config = {
        "service_url": "https://lab.example:8443",
        "token": "x" * 64,
        "ca_file": str(tmp_path / "ca.crt"),
        "archives_path": str(archives),
        "state_dir": str(tmp_path / "state"),
    }
    instance = forward.Forwarder(config)
    with archives.open("ab") as output:
        output.write(b'ial":1}\n{"new":18446744073709551614}\n{"waiting":')
    instance.prepare()
    batch = json.loads(instance.spool.read_text())
    assert [r["raw"] for r in batch["records"]] == [{"new": 18446744073709551614}]
    cursor_before = instance.state.read_bytes()

    def unavailable(envelope):
        raise OSError("unavailable")

    with pytest.raises(OSError):
        instance.deliver(sender=unavailable)
    assert instance.spool.exists() and instance.state.read_bytes() == cursor_before
    instance.deliver(
        sender=lambda envelope: {
            "accepted": 1,
            "duplicates": 0,
            "quarantined": 0,
            "ignored": 0,
        }
    )
    assert not instance.spool.exists()
    assert instance.prepare() is False
    with archives.open("ab") as output:
        output.write(b"2}\n")
    assert instance.prepare() is True
    assert json.loads(instance.spool.read_text())["records"][0]["raw"] == {"waiting": 2}


def test_forwarder_rotation_fails_without_skipping(tmp_path):
    forward = load_module("lab_runtime.lab_forward_test_rotation", "forwarder.py")
    archives = tmp_path / "archives.json"
    archives.write_bytes(b'{"old":1}\n')
    instance = forward.Forwarder(
        {
            "service_url": "https://lab.example",
            "token": "x" * 64,
            "ca_file": str(tmp_path / "ca.crt"),
            "archives_path": str(archives),
            "state_dir": str(tmp_path / "state"),
        }
    )
    # Rotation whose old bytes are gone (not held open, not renamed, not compressed):
    # the stream must stop for review instead of silently starting elsewhere.
    archives.unlink()
    archives.write_bytes(b'{"new":1}\n')
    with pytest.raises(ValueError, match="rotat|truncat"):
        instance.prepare()
    assert json.loads(instance.review.read_text())["reason"] == "ARCHIVES_ROTATED_OR_TRUNCATED"
    assert not instance.spool.exists()
    restarted = forward.Forwarder(instance.config)
    with pytest.raises(ValueError, match="review"):
        restarted.prepare()


def test_forwarder_signed_eof_heartbeat_detects_partial_and_rotation(tmp_path):
    from lab_runtime.wire import verify_envelope

    forward = load_module("lab_runtime.lab_forward_transport", "forwarder.py")
    archives = tmp_path / "archives.json"
    archives.write_bytes(b"")
    instance = forward.Forwarder(
        {
            "service_url": "https://lab.example",
            "token": "x" * 64,
            "ca_file": str(tmp_path / "ca.crt"),
            "archives_path": str(archives),
            "state_dir": str(tmp_path / "state"),
        }
    )
    marks = []

    def acknowledge(envelope):
        marks.append(
            verify_envelope(
                envelope,
                "x" * 64,
                tmp_path / "auth.db",
            )
        )
        return {"accepted": True}

    assert instance.prepare() is False
    instance.heartbeat(sender=acknowledge)
    assert marks[-1]["eof"] is True and marks[-1]["healthy"] is True
    archives.write_bytes(b'{"partial":')
    assert instance.prepare() is False
    instance.heartbeat(sender=acknowledge)
    assert marks[-1]["eof"] is False and marks[-1]["healthy"] is True
    archives.rename(tmp_path / "archives.rotated")
    archives.write_bytes(b'{"new":1}\n')
    # The renamed file still holds this stream: healthy, but never claimed as EOF.
    instance.heartbeat(sender=acknowledge)
    assert marks[-1]["eof"] is False and marks[-1]["healthy"] is True
    assert not instance.review.exists()
    (tmp_path / "archives.rotated").unlink()
    restarted = forward.Forwarder(instance.config)
    restarted.heartbeat(sender=acknowledge)
    assert marks[-1]["healthy"] is False
    assert marks[-1]["reason"] == "ARCHIVES_ROTATED_OR_TRUNCATED"
    assert restarted.review.exists()


def test_busy_forwarder_emits_watermark_after_acknowledged_batch(tmp_path, monkeypatch):
    from lab_runtime.wire import verify_envelope

    forward = load_module("lab_runtime.lab_forward_busy", "forwarder.py")
    archives = tmp_path / "archives.json"
    archives.write_bytes(b"")
    config = {
        "service_url": "https://lab.example",
        "token": "x" * 64,
        "ca_file": str(tmp_path / "ca.crt"),
        "archives_path": str(archives),
        "state_dir": str(tmp_path / "state"),
    }
    config_path = tmp_path / "forwarder.json"
    config_path.write_text(json.dumps(config))
    config_path.chmod(0o600)
    marks = []
    original = forward.Forwarder

    def start(config):
        instance = original(config)
        # Every loop has fresh native input, while delivery still catches up to EOF.
        archives.write_bytes(b'{"fresh":1}\n')
        instance.send = lambda envelope: {
            "accepted": 1,
            "duplicates": 0,
            "quarantined": 0,
            "ignored": 0,
        }

        def transport_sender(envelope):
            marks.append(verify_envelope(envelope, "x" * 64, tmp_path / "nonces.db"))
            return {"accepted": True}

        instance.send_transport = transport_sender
        return instance

    def one_loop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(forward, "Forwarder", start)
    monkeypatch.setattr(forward.time, "sleep", one_loop)
    monkeypatch.setattr(sys, "argv", ["forwarder", "--config", str(config_path)])
    with pytest.raises(KeyboardInterrupt):
        forward.main()
    assert len(marks) == 1
    assert marks[0]["healthy"] is True and marks[0]["eof"] is True


def test_finalizer_matches_core_pipeline_and_revokes_late_changed_window(
    live,
    tmp_path,
    monkeypatch,
):
    from api.app.contracts import WazuhAlert
    from ml.context import build_baseline
    from ml.http_pipeline import aggregate_http_alerts

    start = datetime(2026, 11, 28, tzinfo=UTC).timestamp()
    current = [start + 20]
    monkeypatch.setattr("api.app.feature_state.time.time", lambda: current[0])
    enrollment = (json.dumps(raw_event("2026-11-28T00:00:10Z")) + "\n").encode()
    import hashlib

    snapshot = build_baseline(
        [json.loads(enrollment)],
        revision="live-test-baseline",
        captured_at=datetime.fromtimestamp(start + 20, UTC),
        valid_until=datetime.fromtimestamp(start + 1200, UTC),
        source_capture_sha256=hashlib.sha256(enrollment).hexdigest(),
        windows_agent_name="WIN11-TARGET",
    )
    baseline_path = tmp_path / "context-baseline.json"
    baseline_path.write_text(snapshot.model_dump_json())
    captures = tmp_path / "context-captures"
    captures.mkdir()
    (captures / f"{snapshot.source_capture_sha256}.jsonl").write_bytes(enrollment)
    monkeypatch.setenv("CONTEXT_BASELINE_PATH", str(baseline_path))
    adapter = live.LiveAdapter(tmp_path / "state", clock=lambda: current[0])
    assert adapter.status()["baseline_verified"] is True
    current[0] = start + 330
    batch = {
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [
            {"offset": 0, "raw": raw_event("2026-11-28T00:05:10Z", event_id="4625")},
            {"offset": 500, "raw": raw_event("2026-11-28T00:05:20Z")},
        ],
    }
    adapter.ingest(batch)
    assert adapter.finalize() == []
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    finalized = adapter.finalize()
    assert len(finalized) == 1
    result = finalized[0]
    assert result["quality_status"] == "COMPLETE"
    assert result["observed_sources"] == ["windows_security"]
    assert result["account_target_sids"] == ["S-1-5-21-1-2-3-1001"]
    assert result == adapter.finalize()[0]
    with adapter.connection() as db:
        alerts = []
        for row in db.execute("SELECT alert_id,raw_json FROM raw_events"):
            raw = json.loads(row["raw_json"])
            alerts.append(WazuhAlert.model_validate(dict(raw, id=row["alert_id"])))
    offline = aggregate_http_alerts(alerts).incidents[0]
    assert result["incident"] == offline.incident.model_dump(mode="json")
    assert result["ordered_vector"] == offline.ordered_vector
    current[0] = start + 670
    adapter.ingest(
        {
            "stream_id": batch["stream_id"],
            "records": [
                {"offset": 1000, "raw": raw_event("2026-11-28T00:05:25Z", event_id="4625")},
            ],
        }
    )
    changed = adapter.finalize()[0]
    assert changed["quality_status"] == "PARTIAL"
    assert "live:closure_invalidated" in changed["incident"]["review_reasons"]


def test_forwarder_empty_ack_cannot_commit_cursor(tmp_path):
    forward = load_module("lab_runtime.lab_forward_ack", "forwarder.py")
    archives = tmp_path / "archives.json"
    archives.write_bytes(b"")
    instance = forward.Forwarder(
        {
            "service_url": "https://lab.example",
            "token": "x" * 64,
            "ca_file": str(tmp_path / "ca.crt"),
            "archives_path": str(archives),
            "state_dir": str(tmp_path / "state"),
        }
    )
    archives.write_bytes(b'{"value":1}\n')
    instance.prepare()
    original = instance.state.read_bytes()
    with pytest.raises(ValueError, match="acknowledge"):
        instance.deliver(sender=lambda envelope: {})
    assert instance.spool.exists() and instance.state.read_bytes() == original



def test_forwarder_bounded_batch_preserves_all_records(tmp_path):
    from lab_runtime.wire import verify_envelope

    forward = load_module(
        "lab_runtime.lab_forward_bounded_batch",
        "forwarder.py",
    )

    archives = tmp_path / "archives.json"
    archives.write_bytes(b"")

    instance = forward.Forwarder({
        "service_url": "https://lab.example",
        "token": "x" * 64,
        "ca_file": str(tmp_path / "ca.crt"),
        "archives_path": str(archives),
        "state_dir": str(tmp_path / "state"),
    })

    with archives.open("ab") as output:
        for i in range(21):
            output.write(
                json.dumps({"sequence": i}).encode() + bytes([10])
            )

    received = []
    sizes = []
    marks = []

    def acknowledge(envelope):
        body = verify_envelope(
            envelope, "x" * 64, tmp_path / "nonces.db"
        )
        records = body["records"]
        sizes.append(len(records))
        received.extend(r["raw"]["sequence"] for r in records)
        return {
            "accepted": len(records),
            "duplicates": 0,
            "ignored": 0,
            "quarantined": 0,
        }

    def transport_sender(envelope):
        marks.append(verify_envelope(
            envelope, "x" * 64, tmp_path / "nonces.db"
        ))
        return {"accepted": True}

    while instance.prepare():
        instance.deliver(sender=acknowledge)
        instance.heartbeat(sender=transport_sender)

    assert sizes == [8, 8, 5]
    assert received == list(range(21))
    assert [m["eof"] for m in marks] == [False, False, True]
    assert all(m["healthy"] for m in marks)
    assert all(
        a["offset"] < b["offset"]
        for a, b in zip(marks, marks[1:], strict=False)
    )
    assert not instance.spool.exists()
    assert json.loads(instance.state.read_text())["offset"] == (
        archives.stat().st_size
    )



def test_bounded_finalize_prioritizes_new_windows(enrolled_live, monkeypatch):
    adapter, current, start = enrolled_live

    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    old = adapter.finalize()
    assert len(old) == 1

    stream = "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc"

    for offset, at, timestamp in [
        (1000, 670, "2026-11-28T00:10:10Z"),
        (2000, 930, "2026-11-28T00:15:10Z"),
    ]:
        current[0] = start + at
        adapter.ingest({
            "stream_id": stream,
            "records": [{
                "offset": offset,
                "raw": raw_event(timestamp),
            }],
        })

    current[0] = start + 1261
    transport_mark(adapter, start, current[0])

    with adapter.connection() as db:
        ids = {
            row[0]: row[1]
            for row in db.execute(
                "SELECT occurrence,alert_id FROM raw_events"
            )
        }
        assert db.execute(
            "SELECT count(*) FROM finalized"
        ).fetchone()[0] == 1

    original = adapter.features.finalize_window
    called = []

    def tracked(alert_id, **kwargs):
        called.append(alert_id)
        return original(alert_id, **kwargs)

    monkeypatch.setattr(
        adapter.features, "finalize_window", tracked
    )

    adapter.finalize(max_windows=1, max_returns=64)
    assert called[-1] == ids[stream + ":1000"]

    adapter.finalize(max_windows=1, max_returns=64)
    assert called[-1] == ids[stream + ":0"]

    adapter.finalize(max_windows=1, max_returns=64)
    assert called[-1] == ids[stream + ":2000"]

    with adapter.connection() as db:
        assert db.execute(
            "SELECT count(*) FROM finalized"
        ).fetchone()[0] == 3


def test_bounded_finalize_keeps_watermark_guard(enrolled_live):
    adapter, current, start = enrolled_live

    current[0] = start + 661
    transport_mark(adapter, start, current[0], eof=False)

    assert adapter.finalize(
        max_windows=1, max_returns=64
    ) == []

    current[0] = start + 691

    result = adapter.finalize(
        max_windows=1, max_returns=64
    )

    assert len(result) == 1
    assert result[0]["quality_status"] == "PARTIAL"
    assert "live:transport_watermark_unproven" in (
        result[0]["incident"]["review_reasons"]
    )



def test_v5_targeted_recheck_keeps_cursors_and_detects_late_input(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    record = adapter.finalize(max_windows=1, max_returns=64)[0]
    key = record["incident"]["incident_id"]
    with adapter.connection() as db:
        cursors = dict(
            db.execute(
                "SELECT key,value FROM metadata WHERE key LIKE '%cursor'"
            ).fetchall()
        )
    checked, reason = adapter.dispatch_snapshot(key, start + 660)
    assert reason is None and checked == record
    with adapter.connection() as db:
        assert dict(
            db.execute(
                "SELECT key,value FROM metadata WHERE key LIKE '%cursor'"
            ).fetchall()
        ) == cursors
    current[0] = start + 665
    adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [{"offset": 1000, "raw": raw_event("2026-11-28T00:05:25Z", event_id="4625")}],
    })
    assert adapter.dispatch_snapshot(key, start + 660) == (None, "live:late_input_since_arm")
    # If that receipt predates the authorization epoch, the targeted core check
    # must still invalidate the changed closure instead of trusting the cache.
    checked, reason = adapter.dispatch_snapshot(key, start + 666)
    assert reason is None
    assert checked["quality_status"] == "PARTIAL"
    assert "live:closure_invalidated" in checked["incident"]["review_reasons"]



def test_v5_pending_raw_blocks_bounded_closure(enrolled_live, monkeypatch):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    with adapter.connection() as db:
        db.execute("UPDATE raw_events SET status='PENDING'")
    monkeypatch.setattr(adapter, "_recover_pending", lambda **kwargs: None)
    assert adapter.finalize(max_windows=1, max_returns=64) == []
    assert adapter.dispatch_snapshot("unknown", start + 660) == (None, "live:dispatch_pending_raw")
    with adapter.connection() as db:
        assert db.execute("SELECT count(*) FROM finalized").fetchone()[0] == 0



def test_v6_recent_acknowledged_eof_survives_backlog_without_authorizing_dispatch(
    enrolled_live, live
):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    current[0] = start + 665
    transport_mark(adapter, start, current[0], eof=False)
    restarted = live.LiveAdapter(adapter.root, clock=lambda: current[0])
    result = restarted.finalize()[0]
    assert result["quality_status"] == "COMPLETE"
    assert result["transport_proof"]["eof"] is True
    assert result["transport_proof"]["observed_at"] == start + 661
    assert restarted.status()["transport"]["latest"]["eof"] is False
    assert restarted.dispatch_snapshot(result["incident"]["incident_id"], start + 660) == (
        None, "live:dispatch_proof_unavailable"
    )
    current[0] = start + 666
    transport_mark(restarted, start, current[0])
    assert restarted.dispatch_snapshot(
        result["incident"]["incident_id"], start + 660
    ) == (result, None)


@pytest.mark.parametrize(
    "failure",
    ["stale", "before_close", "gap", "foreign_stream", "late_bucket_input"],
)
def test_v6_cached_eof_cannot_hide_unproven_closure(enrolled_live, failure):
    adapter, current, start = enrolled_live
    current[0] = start + (659 if failure == "before_close" else 661)
    transport_mark(adapter, start, current[0])
    if failure == "late_bucket_input":
        current[0] = start + 662
        adapter.ingest({
            "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
            "records": [{
                "offset": 1000,
                "raw": raw_event("2026-11-28T00:05:25Z", event_id="4625"),
            }],
        })
    if failure == "gap":
        current[0] = start + 662
        transport_mark(adapter, start, current[0], healthy=False, eof=False)
    if failure == "foreign_stream":
        current[0] = start + 665
        body = dict(adapter.status()["transport"]["latest"],
                    stream_id="a0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
                    started_at=current[0], observed_at=current[0], eof=False)
        adapter.transport(body)
    else:
        current[0] = start + (678 if failure == "stale" else 665)
        transport_mark(adapter, start, current[0], eof=False)
    assert adapter.finalize() == []
    current[0] = start + 691
    records = adapter.finalize()
    assert records and all(r["quality_status"] == "PARTIAL" for r in records)
    assert all(
        "live:transport_watermark_unproven" in r["incident"]["review_reasons"]
        for r in records
    )


def test_v6_forwarder_optional_sample_never_fabricates_eof(tmp_path):
    from lab_runtime.wire import verify_envelope

    forward = load_module("lab_runtime.lab_forward_v6", "forwarder.py")
    archives = tmp_path / "archives.json"
    archives.write_bytes(b"")
    instance = forward.Forwarder({
        "service_url": "https://lab.example",
        "token": "x" * 64,
        "ca_file": str(tmp_path / "ca.crt"),
        "archives_path": str(archives),
        "state_dir": str(tmp_path / "state"),
    })
    marks = []

    def acknowledge(envelope):
        marks.append(verify_envelope(envelope, "x" * 64, tmp_path / "auth.db"))
        return {"accepted": True}

    archives.write_bytes(b'{"new":1}\n')
    assert instance.prepare()
    assert instance.heartbeat(eof_only=True, sender=acknowledge) is None
    assert marks == []
    instance.deliver(sender=lambda envelope: {
        "accepted": 1, "duplicates": 0, "quarantined": 0, "ignored": 0,
    })
    instance.heartbeat(eof_only=True, sender=acknowledge)
    assert marks[-1]["eof"] is True and marks[-1]["healthy"] is True
    archives.write_bytes(b'')
    instance.heartbeat(eof_only=True, sender=acknowledge)
    assert marks[-1]["healthy"] is False  # truncated, never suppressed
    assert instance.review.exists()


def test_v6_forwarder_drains_backlog_without_idle_delay(tmp_path, monkeypatch):
    forward = load_module("lab_runtime.lab_forward_drain", "forwarder.py")
    archives = tmp_path / "archives.json"
    archives.write_bytes(b"")
    config = {
        "service_url": "https://lab.example",
        "token": "x" * 64,
        "ca_file": str(tmp_path / "ca.crt"),
        "archives_path": str(archives),
        "state_dir": str(tmp_path / "state"),
    }
    config_path = tmp_path / "forwarder.json"
    config_path.write_text(json.dumps(config))
    config_path.chmod(0o600)
    original = forward.Forwarder
    sizes = []
    sleeps = []

    def start(config):
        instance = original(config)
        archives.write_bytes(b'{"fresh":1}\n' * 21)

        def deliver(envelope):
            size = len(json.loads(instance.spool.read_text())["records"])
            sizes.append(size)
            return dict(
                accepted=size, duplicates=0, quarantined=0, ignored=0
            )

        instance.send = deliver
        instance.send_transport = lambda envelope: {"accepted": True}
        return instance

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 4:
            raise KeyboardInterrupt

    monkeypatch.setattr(forward, "Forwarder", start)
    monkeypatch.setattr(forward.time, "sleep", sleep)
    monkeypatch.setattr(sys, "argv", ["forwarder", "--config", str(config_path)])

    with pytest.raises(KeyboardInterrupt):
        forward.main()

    assert sizes == [8, 8, 5]
    assert sleeps == [0.05, 0.05, 0.05, 1.0]


def test_v6_ingress_recovery_is_bounded(enrolled_live, monkeypatch):
    adapter, current, start = enrolled_live
    current[0] = start + 335
    original = adapter._recover_pending
    limits = []

    def tracked(**kwargs):
        limits.append(kwargs.get("limit"))
        return original(**kwargs)

    monkeypatch.setattr(adapter, "_recover_pending", tracked)

    result = adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [
            {
                "offset": 1000 + i,
                "raw": raw_event("2026-11-28T00:05:20Z"),
            }
            for i in range(12)
        ],
    })

    assert result["accepted"] == 12
    assert limits == [8]

    with adapter.connection() as db:
        pending = db.execute(
            "SELECT count(*) FROM raw_events WHERE status='PENDING'"
        ).fetchone()[0]

    assert pending == 4
    adapter._recover_pending(limit=64)

    with adapter.connection() as db:
        pending = db.execute(
            "SELECT count(*) FROM raw_events WHERE status='PENDING'"
        ).fetchone()[0]

    assert pending == 0


def test_v6_recovery_deadline_preserves_pending(
    enrolled_live, monkeypatch
):
    adapter, current, start = enrolled_live
    current[0] = start + 335

    original = adapter._recover_pending

    monkeypatch.setattr(
        adapter, "_recover_pending", lambda **kwargs: None
    )

    result = adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [
            {
                "offset": 2000 + i,
                "raw": raw_event("2026-11-28T00:05:20Z"),
            }
            for i in range(5)
        ],
    })

    assert result["accepted"] == 5

    def pending_count():
        with adapter.connection() as db:
            return db.execute(
                "SELECT count(*) FROM raw_events "
                "WHERE status='PENDING'"
            ).fetchone()[0]

    assert pending_count() == 5

    monkeypatch.setattr(
        adapter, "_recover_pending", original
    )

    # Expired budget allows one recovery item to make progress.
    adapter._recover_pending(limit=64, deadline=0)

    assert pending_count() == 4

    adapter._recover_pending(limit=64)

    assert pending_count() == 0


def test_v6_finalize_does_not_start_anchor_after_budget(
    enrolled_live, monkeypatch
):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])

    import time

    monotonic_start = time.monotonic()
    ticks = iter([monotonic_start] + [monotonic_start + 3] * 100)

    monkeypatch.setattr(
        time, "monotonic", lambda: next(ticks, monotonic_start + 3)
    )

    def forbidden(*args, **kwargs):
        raise AssertionError("anchor started after deadline")

    monkeypatch.setattr(
        adapter.features, "finalize_window", forbidden
    )

    assert adapter.finalize(
        max_windows=24, max_returns=64
    ) == []

    with adapter.connection() as db:
        assert db.execute(
            "SELECT count(*) FROM finalized"
        ).fetchone()[0] == 0

        assert db.execute(
            "SELECT count(*) FROM raw_events "
            "WHERE status='INGESTED'"
        ).fetchone()[0] == 1


def test_feature_admission_preserves_noise_bytes_without_scheduling(enrolled_live, monkeypatch):
    adapter, _, _ = enrolled_live

    def forbidden(*args, **kwargs):
        raise AssertionError("unrelated host noise entered feature aggregation")

    monkeypatch.setattr(adapter.features, "ingest", forbidden)
    records = [{
        "offset": 1000 + index,
        "raw": {
            "timestamp": "2026-11-28T00:05:20Z",
            "agent": {"name": "NET-SENSOR", "id": "002"},
            "decoder": {"name": "sca" if index % 2 else "ossec"},
            "full_log": "kiểm tra df -P / — journald",
        },
    } for index in range(128)]
    result = adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc", "records": records,
    })
    assert result == {"accepted": 0, "duplicates": 0, "quarantined": 0, "ignored": 128}
    with adapter.connection() as db:
        rows = db.execute("SELECT * FROM raw_events WHERE status='IGNORED'").fetchall()
    assert len(rows) == 128
    expected = {row["offset"]: row["raw"] for row in records}
    for row in rows:
        assert json.loads(row["raw_json"]) == expected[int(row["occurrence"].rsplit(":", 1)[1])]
        assert hashlib.sha256(row["raw_json"].encode()).hexdigest() == row["digest"]
        assert row["incident_id"] is None
        assert row["scope_reason"] == "live:outside_feature_profile"
    assert adapter.status()["review_records"] == 0


@pytest.mark.parametrize("agent", [None, {}, {"name": []}, {"name": 1}])
def test_feature_admission_does_not_ignore_missing_agent_proof(enrolled_live, agent):
    adapter, _, _ = enrolled_live
    raw = raw_event("2026-11-28T00:05:20Z")
    raw["agent"] = agent
    result = adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [{"offset": 1000, "raw": raw}],
    })
    assert result["quarantined"] == 1
    assert result["ignored"] == 0


@pytest.mark.parametrize("event_type", ["alert", "flow", "dns", "http", "tls"])
def test_feature_admission_keeps_every_supported_eve_type(live, event_type):
    assert live.LiveAdapter._feature_input({"data": {"event_type": event_type}})


@pytest.mark.parametrize("event_id", ["1", "3", "5", "22", "4624", "4625", "", "bad-id"])
def test_feature_admission_keeps_uncertain_native_inputs(live, event_id):
    raw = raw_event("2026-11-28T00:05:20Z", event_id=event_id)
    raw["data"]["win"]["system"].pop("providerName")
    assert live.LiveAdapter._feature_input(raw)


@pytest.mark.parametrize("event_id", ["", "bad-id", None])
def test_uncertain_native_event_id_is_reviewed_not_ignored(enrolled_live, event_id):
    adapter, current, start = enrolled_live
    adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc", "records": [{
            "offset": 1000, "raw": raw_event("2026-11-28T00:05:20Z", event_id=event_id),
        }],
    })
    with adapter.connection() as db:
        row = db.execute("SELECT status,error FROM raw_events WHERE occurrence LIKE '%:1000'")
        assert tuple(row.fetchone()) == ("QUARANTINED", "live:invalid_native_event_id")
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    record = adapter.finalize()[0]
    assert record["quality_status"] == "PARTIAL"


def test_feature_admission_upgrade_keeps_raw_and_historical_outcomes(enrolled_live, live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    original = adapter.finalize()[0]
    with adapter.connection() as db:
        # Emulate a pre-upgrade unknown host event scheduled by the old adapter.
        row = dict(db.execute("SELECT * FROM raw_events LIMIT 1").fetchone())
        raw = {"timestamp": "2026-11-28T00:05:20Z", "agent": {"name": "NET-SENSOR"},
               "full_log": "df -P /"}
        native = json.dumps(raw, sort_keys=True, separators=(",", ":"))
        db.execute(
            "INSERT INTO raw_events(occurrence,alert_id,digest,raw_json,received_at,event_at,"
            "status,incident_id,close_at) VALUES (?,?,?,?,?,?,'INGESTED','old-noise',?)",
            ("legacy-noise", "old-noise", hashlib.sha256(native.encode()).hexdigest(),
             native, row["received_at"], row["event_at"], row["close_at"]),
        )
        db.execute("DELETE FROM metadata WHERE key='feature_admission_v1'")
    restarted = live.LiveAdapter(adapter.root, clock=lambda: current[0])
    with restarted.connection() as db:
        migrated = db.execute("SELECT * FROM raw_events WHERE occurrence='legacy-noise'").fetchone()
        history = json.loads(db.execute("SELECT result_json FROM finalized").fetchone()[0])
    assert migrated["status"] == "IGNORED"
    assert migrated["raw_json"] == native
    assert migrated["digest"] == hashlib.sha256(native.encode()).hexdigest()
    assert migrated["incident_id"] == "old-noise"  # Historical link remains auditable.
    assert original == history


def test_process_exit_remains_identity_context_without_unknown_queue(enrolled_live):
    adapter, _, _ = enrolled_live
    raw = raw_event("2026-11-28T00:05:20Z", event_id="5")
    raw["data"]["win"]["system"].update({
        "providerName": "Microsoft-Windows-Sysmon",
        "channel": "Microsoft-Windows-Sysmon/Operational",
    })
    raw["data"]["win"]["eventdata"] = {
        "processGuid": "{12345678-1234-1234-1234-123456789abc}",
        "processId": "1234", "image": "C:\\Windows\\System32\\curl.exe",
        "utcTime": "2026-11-28 00:05:20.000",
    }
    adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [{"offset": 1000, "raw": raw}],
    })
    with adapter.connection() as db:
        row = db.execute("SELECT * FROM raw_events WHERE occurrence LIKE '%:1000'").fetchone()
    assert row["status"] == "INGESTED"
    assert row["incident_id"] is row["close_at"] is None
    with adapter.features._connection() as db:
        assert db.execute("SELECT count(*) FROM process_identity_events").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM wazuh_alerts").fetchone()[0] == 2


def test_bounded_page_counts_incidents_instead_of_dense_raw_anchors(enrolled_live, monkeypatch):
    adapter, current, start = enrolled_live
    records = []
    for index in range(28):
        raw = raw_event("2026-11-28T00:05:20Z")
        if index >= 24:
            raw["data"]["win"]["eventdata"]["ipAddress"] = f"10.40.0.{index}"
        records.append({"offset": 1000 + index, "raw": raw})
    adapter.ingest({"stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc", "records": records})
    adapter._recover_pending()
    with adapter.connection() as db:
        assert db.execute("SELECT count(DISTINCT incident_id) FROM raw_events").fetchone()[0] == 5
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    called = []
    original = adapter.features.finalize_window

    def tracked(alert_id, **kwargs):
        called.append(alert_id)
        return original(alert_id, **kwargs)

    monkeypatch.setattr(adapter.features, "finalize_window", tracked)
    # This test isolates page membership; the separate deadline test covers time budgets.
    monkeypatch.setattr("time.monotonic", lambda: 0.0)
    adapter.finalize(max_windows=3, max_returns=64)
    assert len(called) == len(set(called)) == 3


def test_background_close_cache_keeps_late_input_and_targeted_checks(enrolled_live, monkeypatch):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    result = adapter.finalize(max_windows=24, max_returns=64)[0]
    assert result["quality_status"] == "COMPLETE"
    core_derive = adapter.features._derive_batch
    calls = []

    def tracked(*args, **kwargs):
        calls.append(args)
        return core_derive(*args, **kwargs)

    monkeypatch.setattr(adapter.features, "_derive_batch", tracked)
    adapter.finalize(max_windows=24, max_returns=64)
    assert not calls
    closed = []
    core_close = adapter.features.finalize_window

    def tracked_close(*args, **kwargs):
        closed.append(args)
        return core_close(*args, **kwargs)

    monkeypatch.setattr(adapter.features, "finalize_window", tracked_close)
    adapter.finalize(incident_id=result["incident"]["incident_id"])
    assert len(closed) == 1  # Every closure guard still executes on dispatch.
    current[0] = start + 670
    adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc", "records": [{
            "offset": 1000, "raw": raw_event("2026-11-28T00:05:25Z", event_id="4625"),
        }],
    })
    changed = adapter.finalize(max_windows=24, max_returns=64)[0]
    assert len(calls) == 1
    assert changed["quality_status"] == "PARTIAL"
    assert "live:closure_invalidated" in changed["incident"]["review_reasons"]


def test_background_cache_invalidates_cross_bucket_process_identity(enrolled_live, monkeypatch):
    from api.app.contracts import WazuhAlert

    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    adapter.finalize(max_windows=24, max_returns=64)
    original = adapter.features._derive_batch
    calls = []

    def tracked(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter.features, "_derive_batch", tracked)
    with adapter.features._connection() as db:
        alerts = [WazuhAlert.model_validate_json(row[0]) for row in db.execute(
            "SELECT payload_json FROM wazuh_alerts ORDER BY alert_id"
        )]
    identity = WazuhAlert.model_validate(raw_event(
        "2026-11-28T00:01:00Z", native_id="earlier-creation", event_id="1",
    ))
    adapter.features._aggregate_alerts(alerts, window_minutes=5, process_context=[identity])
    assert len(calls) == 1


def test_background_cache_does_not_hide_quarantine_or_transport_changes(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    assert adapter.finalize(max_windows=24, max_returns=64)[0]["quality_status"] == "COMPLETE"
    malformed = raw_event("2026-11-28T00:05:25Z", event_id="1")
    adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [{"offset": 1000, "raw": malformed}],
    })
    transport_mark(adapter, start, current[0], healthy=False)
    record = adapter.finalize(max_windows=24, max_returns=64)[0]
    assert record["quality_status"] == "PARTIAL"
    assert "live:quarantined_input_in_window" in record["incident"]["review_reasons"]


@pytest.mark.parametrize("failure", ["retention", "closure_digest", "source_change"])
def test_batch_cache_never_bypasses_core_closure_guards(enrolled_live, failure, monkeypatch):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    first = adapter.finalize(max_windows=24, max_returns=64)[0]
    assert first["quality_status"] == "COMPLETE"
    if failure == "retention":
        current[0] = start + 90_000
        with adapter.connection() as db:
            anchor_id = db.execute("SELECT alert_id FROM raw_events LIMIT 1").fetchone()[0]
        with pytest.raises(ValueError, match="retention"):
            adapter.features.finalize_window(anchor_id, window_minutes=5)
        return
    elif failure == "closure_digest":
        with adapter.features._connection() as db:
            db.execute("UPDATE closed_feature_windows SET input_hash='changed'")
    else:
        monkeypatch.setattr("api.app.feature_state.http_config_fingerprint", lambda: "changed")
    # Targeted checks must re-run these guards even with a warm aggregation cache.
    record = adapter.finalize(incident_id=first["incident"]["incident_id"])[0]
    assert record["quality_status"] == "PARTIAL"
    assert "live:closure_invalidated" in record["incident"]["review_reasons"]


def test_v6_outbox_survives_restart_and_requires_exact_ack(
    enrolled_live, live
):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])

    records = adapter.finalize(max_windows=24, max_returns=64)
    assert len(records) == 1

    record = records[0]

    restarted = live.LiveAdapter(
        adapter.root, clock=lambda: current[0]
    )

    assert restarted.finalize(
        max_windows=24, max_returns=64
    ) == records

    stale = json.loads(json.dumps(record))
    stale["quality_status"] = "PARTIAL"

    assert restarted.acknowledge_finalized(stale) is False
    assert restarted.acknowledge_finalized(record) is True

    assert restarted.finalize(
        max_windows=24, max_returns=64
    ) == []

    # Full historical export must remain available.
    assert restarted.finalize() == records


def test_v6_outbox_changed_result_invalidates_old_ack(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])

    original = adapter.finalize(
        max_windows=24, max_returns=64
    )[0]

    assert adapter.acknowledge_finalized(original)

    current[0] = start + 665
    adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [{
            "offset": 1000,
            "raw": raw_event(
                "2026-11-28T00:05:25Z",
                event_id="4625",
            ),
        }],
    })

    changed = adapter.finalize(
        max_windows=24, max_returns=64
    )[0]

    assert changed["quality_status"] == "PARTIAL"
    assert changed != original

    assert adapter.acknowledge_finalized(original) is False
    assert adapter.acknowledge_finalized(changed) is True

    with adapter.connection() as db:
        assert db.execute(
            "SELECT count(*) FROM delivery_outbox"
        ).fetchone()[0] == 0

        assert db.execute(
            "SELECT count(*) FROM finalized"
        ).fetchone()[0] == 1


def test_v6_outbox_migrates_existing_history_only_once(
    enrolled_live, live
):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])

    records = adapter.finalize()
    assert len(records) == 1
    record = records[0]

    # Simulate a database created before the outbox upgrade.
    with adapter.connection() as db:
        db.execute("DROP TABLE delivery_outbox")
        db.execute(
            "DELETE FROM metadata "
            "WHERE key='outbox_initialized'"
        )

    restarted = live.LiveAdapter(
        adapter.root, clock=lambda: current[0]
    )

    assert restarted.finalize(
        max_windows=24, max_returns=64
    ) == records

    assert restarted.acknowledge_finalized(record)

    restarted_again = live.LiveAdapter(
        adapter.root, clock=lambda: current[0]
    )

    assert restarted_again.finalize(
        max_windows=24, max_returns=64
    ) == []

    assert restarted_again.finalize() == records


def test_v6_overdue_heartbeat_precedes_next_batch(
    tmp_path, monkeypatch
):
    forward = load_module(
        "lab_runtime.lab_forward_heartbeat_priority",
        "forwarder.py",
    )

    config_path = tmp_path / "forwarder.json"
    config_path.write_text('{"poll_seconds":1}')
    config_path.chmod(0o600)

    current = [100.0]
    calls = []

    class FakeForwarder:
        def __init__(self, config):
            pass

        def prepare(self):
            calls.append("prepare")
            return True

        def deliver(self):
            calls.append("deliver")
            return dict(
                accepted=8, duplicates=0,
                quarantined=0, ignored=0,
            )

        def heartbeat(self, **kwargs):
            calls.append("heartbeat")
            return {"accepted": True}

    def sleep(seconds):
        if calls.count("deliver") == 2:
            raise KeyboardInterrupt
        current[0] += 6

    monkeypatch.setattr(forward, "Forwarder", FakeForwarder)
    monkeypatch.setattr(
        forward.time, "monotonic", lambda: current[0]
    )
    monkeypatch.setattr(forward.time, "sleep", sleep)
    monkeypatch.setattr(
        sys, "argv",
        ["forwarder", "--config", str(config_path)],
    )

    with pytest.raises(KeyboardInterrupt):
        forward.main()

    assert calls == [
        "prepare",
        "deliver",
        "heartbeat",
        "heartbeat",
        "prepare",
        "deliver",
    ]


@pytest.mark.parametrize("spoofed", [False, True])
def test_c2_record_carries_native_network_process_guids(enrolled_live, spoofed):
    """C02: Control links windows only on the native Sysmon process GUID."""
    adapter, current, start = enrolled_live
    records = []
    events = [
        ("net-1", "Microsoft-Windows-Sysmon", "{AAAA0000-0000-0000-0000-000000000001}"),
        ("net-2", "Microsoft-Windows-Sysmon", "{aaaa0000-0000-0000-0000-000000000001}"),
    ]
    if spoofed:
        events.append(("net-3", "Spoofed-Provider", "{BBBB0000-0000-0000-0000-000000000002}"))
    for offset, (native_id, provider, guid) in enumerate(events):
        raw = raw_event(f"2026-11-28T00:05:2{offset}Z", native_id=native_id, event_id="3")
        raw["location"] = "Microsoft-Windows-Sysmon/Operational"
        raw["data"]["win"]["system"].update(
            providerName=provider, channel="Microsoft-Windows-Sysmon/Operational"
        )
        raw["data"]["win"]["eventdata"] = {
            "processGuid": guid, "image": "C:\\Program Files\\Contoso\\updater.exe",
            "sourceIp": "10.20.0.10", "sourcePort": str(50001 + offset), "protocol": "tcp",
            "destinationIp": "10.40.0.10", "destinationPort": "8081", "initiated": "true",
            "utcTime": f"2026-11-28 00:05:2{offset}.000",
        }
        records.append({"offset": 1000 + offset, "raw": raw})
    adapter.ingest({"stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc", "records": records})
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    results = {r["incident"]["family_hint"]: r for r in adapter.finalize()}
    c2 = results["c2"]
    # GUIDs are case-insensitive and de-duplicated. A spoofed provider is not
    # native proof: the record is held for review and contributes no identity.
    if spoofed:
        assert "live:unproven_native_source" in c2["incident"]["review_reasons"]
        assert c2["network_process_guids"] == []
    else:
        assert c2["network_process_guids"] == ["{aaaa0000-0000-0000-0000-000000000001}"]
    assert results["account"]["network_process_guids"] == []


def iso(start, offset):
    return datetime.fromtimestamp(start + offset, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def suricata_flow(start_iso, emitted_iso):
    """A Suricata EVE flow: attributed to its start but emitted at flow end."""
    return {
        "id": "suricata-flow",
        "timestamp": emitted_iso,
        "rule": {"id": "86601", "level": 3},
        "agent": {"id": "005", "name": "NET-SENSOR"},
        "location": "/var/log/suricata/eve.json",
        "data": {
            "event_type": "flow",
            "timestamp": emitted_iso,
            "src_ip": "10.20.0.10",
            "dest_ip": "10.40.0.10",
            "src_port": 60036,
            "dest_port": 8081,
            "proto": "TCP",
            "flow": {
                "start": start_iso,
                "pkts_toserver": 4,
                "pkts_toclient": 4,
                "bytes_toserver": 512,
                "bytes_toclient": 512,
                "state": "closed",
                "reason": "timeout",
            },
        },
    }


def test_publication_time_uses_flow_emission_not_backdated_start():
    from ml.telemetry import event_time, publication_time

    event = suricata_flow("2026-11-28T00:00:30Z", "2026-11-28T00:05:50Z")
    # Feature attribution keeps the flow start; the publication clock is flow end.
    assert event_time(event).isoformat() == "2026-11-28T00:00:30+00:00"
    assert publication_time(event).isoformat() == "2026-11-28T00:05:50+00:00"
    # A non-flow native event publishes at its own clock, unchanged.
    windows = raw_event("2026-11-28T00:05:25Z")
    assert publication_time(windows) == event_time(windows)


def test_ingest_records_flow_emission_as_published_at(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 400
    # Flow started 300s earlier but was only emitted (and delivered) ~2s ago.
    adapter.ingest({
        "stream_id": "f0a50b69-69f0-41e2-a91e-cbf5ccb981dc",
        "records": [{
            "offset": 2000,
            "raw": suricata_flow(iso(start, 100), iso(start, 398)),
        }],
    })
    with adapter.connection() as db:
        row = db.execute(
            "SELECT event_at,published_at,received_at,status "
            "FROM raw_events WHERE occurrence LIKE '%:2000'"
        ).fetchone()
    assert row["status"] != "IGNORED"
    assert row["event_at"] == start + 100          # model attribution: flow start
    assert row["published_at"] == start + 398       # integrity clock: flow end
    assert row["received_at"] == start + 400


def test_flow_emitted_late_but_delivered_on_time_does_not_disarm(enrolled_live):
    adapter, current, start = enrolled_live
    current[0] = start + 661
    transport_mark(adapter, start, current[0])
    record = adapter.finalize(max_windows=1, max_returns=64)[0]
    key = record["incident"]["incident_id"]
    checked, reason = adapter.dispatch_snapshot(key, start + 660)
    assert reason is None and checked == record

    # A flow attributed to a long-closed start window, but published and received
    # on time, must NOT be mistaken for late input. Insert a settled receipt so
    # the guard reads published_at, not the back-dated event_at.
    with adapter.connection() as db:
        db.execute(
            "INSERT INTO raw_events(occurrence,alert_id,digest,raw_json,"
            "received_at,event_at,status,published_at) VALUES (?,?,?,?,?,?,?,?)",
            (
                "flow-stream:1", "flow-ontime", "digest-ontime",
                json.dumps(suricata_flow(iso(start, 30), iso(start, 659))),
                start + 661, start + 30, "INGESTED", start + 659,
            ),
        )
    checked, reason = adapter.dispatch_snapshot(key, start + 660)
    assert reason is None and checked == record

    # A genuinely late receipt (emitted long before it arrived) still disarms.
    with adapter.connection() as db:
        db.execute(
            "UPDATE raw_events SET published_at=? WHERE occurrence='flow-stream:1'",
            (start + 30,),
        )
    assert adapter.dispatch_snapshot(key, start + 660) == (
        None, "live:late_input_since_arm",
    )

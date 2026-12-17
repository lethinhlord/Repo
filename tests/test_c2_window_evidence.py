"""C01 regression: benign HTTP evidence across the fixed 300 s window boundary.

Lab report 16-17/12: C2 evidence quality changed PARTIAL -> COMPLETE between
consecutive windows; the PARTIAL record only said
``flow:missing_final_counters`` and ``http-profile:*:unknown``. These fixtures
use a benign, non-alerting HTTP client (no Suricata alerts, ordinary updater
image) and move evidence across the boundary to show which timing produces which
outcome. Window length, thresholds and the model are unchanged; the fix only
names the failed check (``http-evidence:*`` / ``flow-evidence:*``).
"""

import json
from copy import deepcopy
from datetime import datetime, timedelta

import pytest
from test_http_evidence_profile import alerts_for
from test_supplemental_capture_binding import http_events

BENIGN_IMAGE = "C:\\Program Files\\Contoso\\Updater\\updater.exe"
DETAIL = ("http-evidence:", "flow-evidence:", "evidence-counts:")


def _shift(value, seconds):
    return (datetime.fromisoformat(value) + timedelta(seconds=seconds)).isoformat()


def benign(events, offset=0):
    """Same native shape, benign client: drop IDS alerts, rename the process, shift time."""
    rows = []
    for row in deepcopy(events):
        if "timestamp" in row:
            row["timestamp"] = _shift(row["timestamp"], offset)
        win = row.get("data", {}).get("win")
        if win:
            win["system"]["systemTime"] = _shift(win["system"]["systemTime"], offset)
            data = win["eventdata"]
            for key, value in list(data.items()):
                if key.lower().endswith("time") and isinstance(value, str) and value[:4].isdigit():
                    data[key] = _shift(value, offset)
            if "image" in data:
                data["image"] = BENIGN_IMAGE
            if "commandLine" in data:
                data["commandLine"] = f'"{BENIGN_IMAGE}" --check'
        if "full_log" in row:
            payload = json.loads(row["full_log"])
            if payload["event_type"] == "alert":
                continue
            payload["timestamp"] = _shift(payload["timestamp"], offset)
            for key in ("start", "end"):
                if key in payload.get("flow", {}):
                    payload["flow"][key] = _shift(payload["flow"][key], offset)
            row["full_log"] = json.dumps(payload)
        rows.append(row)
    return rows


def _suricata(row):
    return json.loads(row["full_log"]) if "full_log" in row else None


def drop_flow(events, port):
    """Suricata has not emitted the final flow record when the window closes."""
    return [
        r for r in events
        if not ((p := _suricata(r)) and p["event_type"] == "flow" and p["src_port"] == port)
    ]


def delay_http(events, port, seconds):
    """The HTTP transaction on this connection completes ``seconds`` after connect."""
    for row in events:
        p = _suricata(row)
        if p and p["event_type"] == "http" and p["src_port"] == port:
            p["timestamp"] = row["timestamp"] = _shift(p["timestamp"], seconds)
            row["full_log"] = json.dumps(p)
    return events


def keepalive(events, keep, absorb):
    """Carry connection ``absorb``'s request on connection ``keep`` (HTTP/1.1 keep-alive)."""
    rows, absorbed = [], None
    for row in events:
        win = row.get("data", {}).get("win")
        if (win and win["system"]["eventID"] == "3"
                and win["eventdata"]["sourcePort"] == str(absorb)):
            continue
        p = _suricata(row)
        if p and p["src_port"] == absorb and p["event_type"] == "flow":
            absorbed = p
            continue
        rows.append(row)
    flow_id = None
    for row in rows:
        p = _suricata(row)
        if p and p["src_port"] == keep and p["event_type"] == "http":
            flow_id, p["tx_id"] = p["flow_id"], 0
            row["full_log"] = json.dumps(p)
    for row in rows:
        p = _suricata(row)
        if not p:
            continue
        if p["src_port"] == absorb and p["event_type"] == "http":
            p.update(src_port=keep, flow_id=flow_id, tx_id=1)
        elif p["src_port"] == keep and p["event_type"] == "flow":
            p["flow"]["end"] = absorbed["flow"]["end"]
            p["timestamp"] = row["timestamp"] = absorbed["timestamp"]
            for key in ("bytes_toserver", "bytes_toclient"):
                p["flow"][key] += absorbed["flow"][key]
        row["full_log"] = json.dumps(p)
    return rows


@pytest.fixture
def fixture(tmp_path):
    _, source, events = http_events(tmp_path)
    return source.model_dump(), events


def windows(config, events):
    """Close every window exactly as the live store does: aggregate its raw members."""
    from ml.http_pipeline import aggregate_http_alerts

    result = aggregate_http_alerts(
        alerts_for(events), source_config=config, taxonomy={"rules": []},
        use_runtime_baseline=False,
    )
    return {
        item.incident.start_time.strftime("%M:%S"): item
        for item in result.incidents
        if item.incident.family_hint == "c2"
    }


def masks(item):
    f = item.incident.features
    return f["http_evidence_available"], f["flow_evidence_available"]


def detail(item):
    return sorted(r for r in item.incident.review_reasons if r.startswith(DETAIL))


# Original beacons at 00:10, 00:22.5 ... 01:37.5. +220 s puts six of them in
# 00:00-05:00 (the last, port 50006, at 04:52.5) and two in 05:00-10:00.
OFFSET = 220


def test_benign_control_inside_one_window_is_fully_known(fixture):
    config, events = fixture
    (item,) = windows(config, benign(events)).values()
    assert masks(item) == (1.0, 1.0)
    assert detail(item) == []


def test_one_shot_connections_split_by_the_boundary_stay_known_in_both_windows(fixture):
    config, events = fixture
    result = windows(config, benign(events, OFFSET))
    assert len(result) == 2
    for item in result.values():
        assert masks(item) == (1.0, 1.0)
        assert detail(item) == []


def test_keepalive_connection_crossing_the_boundary_is_named(fixture):
    """Window 1 keeps its own evidence; window 0 cannot prove final flow bytes."""
    config, events = fixture
    early, late = windows(config, keepalive(benign(events, OFFSET), 50006, 50007)).values()
    assert masks(early) == (1.0, 0.0)
    assert "flow-evidence:cross_window_or_invalid_interval" in detail(early)
    assert "flow:cross_window_or_invalid_interval" in early.incident.review_reasons
    assert masks(late) == (1.0, 1.0)


def test_flow_not_emitted_by_close_is_named_and_http_stays_known(fixture):
    config, events = fixture
    early, late = windows(config, drop_flow(benign(events, OFFSET), 50006)).values()
    assert masks(early) == (1.0, 0.0)
    assert detail(early) == [
        "evidence-counts:tcp=6,http=6,http_unbound=0,flow=5",
        "flow-evidence:missing_final_counters",
    ]
    assert masks(late) == (1.0, 1.0)


def test_transaction_completing_after_the_boundary_is_named(fixture):
    config, events = fixture
    early, late = windows(config, delay_http(benign(events, OFFSET), 50006, 8)).values()
    assert masks(early) == (0.0, 0.0)
    assert detail(early) == [
        "evidence-counts:tcp=6,http=5,http_unbound=0,flow=6",
        "flow-evidence:requires_http_evidence",
        "http-evidence:connection_without_transaction",
    ]
    assert masks(late) == (1.0, 1.0)


def test_lab_22_46_reason_set_is_reproduced_and_now_explained(fixture):
    """Report C01, record 291458DD6C1C: the generic reasons alone are ambiguous.

    A request still open at the boundary plus a flow record not yet emitted gives
    exactly the lab's three generic reasons; the new detail tells them apart.
    """
    config, events = fixture
    rows = drop_flow(delay_http(benign(events, OFFSET), 50006, 8), 50005)
    early, late = windows(config, rows).values()
    generic = {
        "flow:missing_final_counters",
        "http-profile:flow_evidence_available:unknown",
        "http-profile:http_evidence_available:unknown",
    }
    assert generic <= set(early.incident.review_reasons)
    assert early.incident.observation_quality == "PARTIAL"
    assert "http-evidence:connection_without_transaction" in detail(early)
    assert masks(late) == (1.0, 1.0)


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("status", None, "response_status_missing_or_invalid"),
        ("length", None, "response_length_missing_or_invalid"),
        ("http_method", "HEAD", "unsupported_http_method"),
    ],
)
def test_unusable_transaction_field_is_named(fixture, field, value, code):
    config, events = fixture
    rows = benign(events)
    for row in rows:
        p = _suricata(row)
        if p and p["event_type"] == "http" and p["src_port"] == 50003:
            if value is None:
                p["http"].pop(field)
            else:
                p["http"][field] = value
            row["full_log"] = json.dumps(p)
    (item,) = windows(config, rows).values()
    assert masks(item) == (0.0, 0.0)
    assert f"http-evidence:{code}" in detail(item)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: e,
        lambda e: keepalive(e, 50006, 50007),
        lambda e: drop_flow(e, 50006),
        lambda e: delay_http(e, 50006, 8),
    ],
)
def test_diagnostics_never_change_features_or_masks(fixture, mutate):
    from ml.feature_pipeline import derive_c2_network_evidence
    from ml.http_features import derive_http_features

    config, events = fixture
    alerts = alerts_for(mutate(benign(events, OFFSET)))
    proof = derive_c2_network_evidence(alerts, config, taxonomy={"rules": []})
    notes = []
    assert derive_http_features(alerts, proof, config) == derive_http_features(
        alerts, proof, config, diagnostics=notes
    )

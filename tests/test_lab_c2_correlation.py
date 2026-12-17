"""C02 regression: consecutive C2 windows of one process become one linked chain.

Lab report 16-17/12: INC-FV3-2FB054D06E16 (23:21:20) and INC-FV3-108319D17E6B
(23:26:20) were both COMPLETE, possibly one behaviour, with the same Process GUID
unverified. incident_id binds asset + 300 s bucket by design, so each window is
its own record; Control now links windows only on native proof (same Sysmon
process GUID + same destination), keeps each window's own record and decision,
and never creates a second block for the same chain while one is active.
"""

import json
import time
from datetime import UTC, datetime

import pytest
from test_lab_control import engine, enroll, incident

GUID = "{0f1e2d3c-0000-0000-0000-000000000001}"
OTHER = "{0f1e2d3c-0000-0000-0000-000000000002}"
BUCKET = (int(time.time()) // 300 - 2) * 300


def window(key, bucket, guids, *, target="10.40.0.10"):
    row = incident()
    row["incident"].update(
        incident_id=key,
        start_time=datetime.fromtimestamp(bucket + 12, UTC).isoformat(),
        end_time=time.time(),
    )
    row["incident"]["indicator"] = target
    row["incident"]["indicator_attribution"]["destination"] = target
    row["network_process_guids"] = guids
    row["quality_status"] = "COMPLETE"
    return row


def decision(control, key):
    row = control.db.execute("SELECT decision FROM incidents WHERE id=?", (key,)).fetchone()
    return json.loads(row["decision"])


def test_same_process_consecutive_windows_form_one_chain(tmp_path):
    c = engine(tmp_path)
    # Accept out of order: hash order inside a tick must not change the chain.
    c.accept_incident(window("w3", BUCKET + 600, [GUID]))
    c.accept_incident(window("w1", BUCKET, [GUID]))
    c.accept_incident(window("w2", BUCKET + 300, [GUID.upper()]))
    c.tick("execution-1")
    first, second, third = (decision(c, k)["correlation"] for k in ("w1", "w2", "w3"))
    assert first["relation"] is None and first["group_id"] == "w1"
    assert second == {
        "group_id": "w1",
        "relation": "same_process_and_destination",
        "previous_incident_id": "w1",
        "related_incident_ids": ["w1"],
        "unverified_related_incident_ids": [],
        "shared_process_guids": [GUID.casefold()],
        "window_start": datetime.fromtimestamp(BUCKET + 300, UTC).isoformat(),
    }
    assert third["group_id"] == "w1" and third["related_incident_ids"] == ["w2", "w1"]
    # Every window keeps its own record and decision (per-window audit trail).
    assert {r["id"] for r in c.db.execute("SELECT id FROM incidents")} == {"w1", "w2", "w3"}


@pytest.mark.parametrize(
    ("guids", "target", "bucket", "relation"),
    [
        ([OTHER], "10.40.0.10", 300, "same_destination_unverified_process"),
        ([], "10.40.0.10", 300, "same_destination_unverified_process"),
        ([GUID], "10.40.0.11", 300, None),
        ([GUID], "10.40.0.10", 600, None),  # not adjacent: a gap breaks the chain
    ],
)
def test_without_native_proof_windows_are_never_merged(tmp_path, guids, target, bucket, relation):
    c = engine(tmp_path)
    c.accept_incident(window("w1", BUCKET, [GUID]))
    c.accept_incident(window("w2", BUCKET + bucket, guids, target=target))
    c.tick("execution-1")
    correlation = decision(c, "w2")["correlation"]
    assert correlation["relation"] == relation
    assert correlation["group_id"] == "w2"
    assert correlation["related_incident_ids"] == []
    expected = ["w1"] if relation else []
    assert correlation["unverified_related_incident_ids"] == expected


def test_auto_path_does_not_create_a_second_block_for_the_same_chain(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.arm()
    c.accept_incident(window("w1", BUCKET, [GUID]))
    assert c.tick("execution-1")["jobs_created"] == 1
    c.accept_incident(window("w2", BUCKET + 300, [GUID]))
    assert c.tick("execution-2")["jobs_created"] == 0
    second = decision(c, "w2")
    assert second["disposition"] == "ASSISTED"
    assert "c2_duplicate_of_active_operation" in second["reasons"]
    assert second["duplicate_of_operation_id"] == decision(c, "w1")["operation_id"]
    audit = [
        json.loads(r["body"])
        for r in c.db.execute("SELECT body FROM audit WHERE event='DUPLICATE_SUPPRESSED'")
    ]
    assert audit == [{
        "incident_id": "w2",
        "operation_id": second["duplicate_of_operation_id"],
        "related_incident_id": "w1",
    }]
    assert len(c.state()["jobs"]) == 1


def test_human_approval_of_a_later_window_names_the_active_operation(tmp_path):
    c = engine(tmp_path)
    enroll(c)
    c.accept_incident(window("w1", BUCKET, [GUID]))
    c.accept_incident(window("w2", BUCKET + 300, [GUID]))
    c.tick("execution-1")  # SHADOW: both ASSISTED, nothing dispatched
    # The live snapshot recheck is covered in test_lab_ood_rollback; isolate dedup here.
    c._reviewed_snapshot_error = lambda record, reviewed: None
    for key in ("w1", "w2"):
        assert decision(c, key)["disposition"] == "ASSISTED"

    def approve(key):
        review = c.review_c2({"incident_id": key})
        return c.approve_c2({
            "incident_id": key, "target": review["target"],
            "evidence_sha256": review["evidence_sha256"],
            "accept_out_of_distribution_risk": False,
        })

    job = approve("w1")
    with pytest.raises(ValueError, match="c2_duplicate_of_active_operation:" + job["operation_id"]):
        approve("w2")
    assert len(c.state()["jobs"]) == 1


def test_account_and_legacy_records_have_no_c2_correlation(tmp_path):
    c = engine(tmp_path)
    legacy = incident()  # no start_time, no process identities (pre-C02 record)
    c.accept_incident(legacy)
    c.tick("execution-1")
    assert decision(c, "i-1")["correlation"] is None

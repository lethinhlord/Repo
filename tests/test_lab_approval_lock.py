"""O02 (16/12): reviewed approval vs. the live evidence lock.

Ingest, transport and finalize hold ``live.lock`` for short bounded periods while the
Forwarder streams Archives. The approval previously tried that lock once without
waiting, so an approval that coincided with an ingest batch failed with
``live:busy_retry_reviewed_approval`` and only the operator's second tap succeeded.
These tests pin the fix: a bounded wait, an explicit holder in the refusal, no partial
state, and exactly one operation under concurrent approvals.
"""

import threading
import time

import pytest
import test_lab_ood_rollback as ood
from test_lab_control import enroll

SERVICE, c2_body, c2_review = ood.SERVICE, ood.c2_body, ood.c2_review
c2 = ood.c2  # shared C2 incident fixture


def hold_live(control, seconds, operation="ingest"):
    """Model another live owner (e.g. a Forwarder ingest batch) holding the lock."""
    locked, release = threading.Event(), threading.Event()

    def run():
        with control.live.lock:
            control.live.lock_holder = {"operation": operation, "since": time.monotonic()}
            locked.set()
            release.wait(timeout=seconds)
            control.live.lock_holder = None

    worker = threading.Thread(target=run)
    worker.start()
    assert locked.wait(timeout=5)
    return worker, release


def test_approval_waits_for_short_live_ingest_instead_of_failing(c2):
    review = c2_review(c2)
    worker, release = hold_live(c2, 0.4)
    try:
        started = time.monotonic()
        job = c2.approve_c2(c2_body(review))
        waited = time.monotonic() - started
    finally:
        release.set()
        worker.join(timeout=5)
    assert job["authority"] == "HUMAN_APPROVED"
    assert 0.3 <= waited < SERVICE.APPROVAL_LIVE_LOCK_TIMEOUT
    assert [j["operation_id"] for j in c2.state()["jobs"]] == [job["operation_id"]]


def test_busy_refusal_names_holder_and_creates_nothing(c2, capsys):
    review = c2_review(c2)
    c2.approval_lock_timeout = 0.2
    worker, release = hold_live(c2, 5, operation="finalize")
    try:
        with pytest.raises(ValueError) as refused:
            c2.approve_c2(c2_body(review))
    finally:
        release.set()
        worker.join(timeout=5)
    message = str(refused.value)
    assert message.startswith(SERVICE.BUSY_APPROVAL)
    assert "finalize" in message and "no operation was created" in message
    assert len(message) <= 256  # HTTP handler truncates details to 256 characters
    assert '"status": "APPROVAL_LIVE_LOCK_BUSY"' in capsys.readouterr().out
    assert c2.state()["jobs"] == []
    # The same reviewed approval succeeds once the owner releases the lock.
    job = c2.approve_c2(c2_body(review))
    assert [j["operation_id"] for j in c2.state()["jobs"]] == [job["operation_id"]]


def test_concurrent_approvals_create_exactly_one_operation(c2):
    review = c2_review(c2)
    worker, release = hold_live(c2, 0.3)
    results, errors = [], []
    barrier = threading.Barrier(4)

    def approve():
        barrier.wait()
        try:
            results.append(c2.approve_c2(c2_body(review))["operation_id"])
        except Exception as error:  # pragma: no cover - surfaced by the assertion below
            errors.append(error)

    threads = [threading.Thread(target=approve) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
    release.set()
    worker.join(timeout=5)
    assert errors == []
    assert len(results) == 4 and len(set(results)) == 1
    jobs = c2.state()["jobs"]
    assert [j["operation_id"] for j in jobs] == results[:1]
    assert [j["operation_id"] for j in enroll(c2)["jobs"]] == results[:1]


def test_holder_marker_is_restored_after_approval(c2):
    review = c2_review(c2)
    c2.live.lock_holder = None
    c2.approve_c2(c2_body(review))
    assert c2.live.lock_holder is None
    assert c2.live.lock.acquire(blocking=False)
    c2.live.lock.release()


def test_tick_and_poll_still_do_not_wait_for_live_lock(c2):
    c2_review(c2)
    worker, release = hold_live(c2, 5)
    try:
        started = time.monotonic()
        enroll(c2)
        assert time.monotonic() - started < 1
    finally:
        release.set()
        worker.join(timeout=5)

"""O01 (17/12): Wazuh Archives rotation must not stop the Forwarder or lose bytes.

Wazuh keeps ``archives.json`` as a link to ``<YYYY>/<Mon>/ossec-archive-<DD>.json``;
at the day change the path moves to a new inode and the previous day is compressed to
``.json.gz``. The Forwarder used to stop for review on any inode change, and systemd
then gave up with "Start request repeated too quickly". These tests pin the new
behaviour: drain the old bytes, start a new stream at byte 0 of the new file, record
every switch, and stop for an operator only when the unread bytes are really gone.
"""

import gzip
import json
import os

import pytest
from lab_runtime.wire import verify_envelope
from test_lab_live import load_module

TOKEN = "x" * 64
ACK = {"accepted": 1, "duplicates": 0, "quarantined": 0, "ignored": 0}


@pytest.fixture
def live():
    return load_module("lab_runtime.lab_live_rotation", "live.py")


@pytest.fixture
def forward(monkeypatch):
    module = load_module("lab_runtime.lab_forward_rotation", "forwarder.py")
    monkeypatch.setattr(module, "ROTATION_SETTLE_SECONDS", 0)
    return module


def line(n, day="16", stamp="00:00:00"):
    record = {"timestamp": f"2026-12-{day}T{stamp}.000+0700", "n": n,
              "pad": "p" * 40, "full_log": f"event {n}"}
    return (json.dumps(record) + "\n").encode()


class WazuhArchives:
    """archives.json hard-linked to a dated file, rotated like the Wazuh manager."""

    def __init__(self, root):
        self.root = root
        self.path = root / "archives.json"
        self.day = None

    def dated(self, day):
        return self.root / "2026" / "Dec" / f"ossec-archive-{day}.json"

    def start(self, day, content=b""):
        target = self.dated(day)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        if self.path.exists():
            self.path.unlink()
        os.link(target, self.path)
        self.day = day

    def append(self, data):
        with self.path.open("ab") as output:
            output.write(data)

    def append_previous(self, day, data):
        with self.dated(day).open("ab") as output:
            output.write(data)

    def compress(self, day):
        plain = self.dated(day)
        with gzip.open(str(plain) + ".gz", "wb") as output:
            output.write(plain.read_bytes())
        plain.unlink()


def config(tmp_path, archives):
    return {
        "service_url": "https://lab.example", "token": TOKEN,
        "ca_file": str(tmp_path / "ca.crt"), "archives_path": str(archives.path),
        "state_dir": str(tmp_path / "state"),
    }


def drain(instance, delivered, rounds=40):
    """Run prepare/deliver like the service loop; collect (stream, offset, n)."""
    idle = 0
    for _ in range(rounds):
        if instance.prepare():
            pending = json.loads(instance.spool.read_text())
            count = len(pending["records"])
            for record in pending["records"]:
                delivered.append((pending["stream_id"], record["offset"], record["raw"]["n"]))
            instance.deliver(sender=lambda envelope, count=count: {**ACK, "accepted": count})
            idle = 0
        else:
            idle += 1
            if idle >= 4:
                return delivered
    return delivered


def ledger(instance):
    return [json.loads(x) for x in instance.ledger.read_text().splitlines()]


def stream_numbers(delivered, stream):
    return [n for s, _, n in delivered if s == stream]


@pytest.fixture
def wazuh(tmp_path):
    archives = WazuhArchives(tmp_path / "archives")
    archives.root.mkdir()
    # Large enough history that the checkpoint carries a full head fingerprint.
    archives.start("16", b"".join(line(n) for n in range(100)))
    return archives


def test_running_forwarder_drains_old_file_then_new_from_byte_zero(forward, tmp_path, wazuh):
    instance = forward.Forwarder(config(tmp_path, wazuh))
    first = json.loads(instance.state.read_text())
    assert first["offset"] > 0 and first["initial_offset"] == first["offset"]
    assert first["head_bytes"] == forward.HEAD_BYTES  # fresh-only start, fingerprinted
    wazuh.append(line(100) + line(101))
    delivered = drain(instance, [])
    assert stream_numbers(delivered, first["stream_id"]) == [100, 101]
    # Day change: the writer still appends to the old inode briefly, then switches.
    wazuh.append(line(102))
    wazuh.start("17", line(200, "17"))
    wazuh.append_previous("16", line(103))
    wazuh.append(line(201, "17"))
    drain(instance, delivered)

    new = json.loads(instance.state.read_text())
    assert new["stream_id"] != first["stream_id"]
    assert new["initial_offset"] == 0
    assert stream_numbers(delivered, first["stream_id"]) == [100, 101, 102, 103]
    assert stream_numbers(delivered, new["stream_id"]) == [200, 201]
    assert len({(s, o) for s, o, _ in delivered}) == len(delivered)  # no duplicate IDs
    assert not instance.review.exists()
    switch, = ledger(instance)
    assert switch["event"] == "ROTATION_CONTINUED"
    assert switch["unread_tail_bytes"] == 0
    assert switch["previous_stream_id"] == first["stream_id"]
    assert (instance.history / f"{first['stream_id']}.json").exists()


def test_restart_after_rotation_finds_renamed_file_by_inode(forward, tmp_path, wazuh):
    instance = forward.Forwarder(config(tmp_path, wazuh))
    stream = json.loads(instance.state.read_text())["stream_id"]
    wazuh.append(line(100) + line(101))
    wazuh.start("17", line(200, "17"))
    # The service was down over midnight: a new process has no open descriptor.
    restarted = forward.Forwarder(instance.config)
    delivered = drain(restarted, [])
    assert stream_numbers(delivered, stream) == [100, 101]
    new = json.loads(restarted.state.read_text())["stream_id"]
    assert stream_numbers(delivered, new) == [200]
    assert ledger(restarted)[0]["previous_source"] == {"kind": "held_or_renamed"}


def test_restart_after_compression_uses_verified_gzip_tail(forward, tmp_path, wazuh):
    instance = forward.Forwarder(config(tmp_path, wazuh))
    stream = json.loads(instance.state.read_text())["stream_id"]
    wazuh.append(line(100) + line(101))
    wazuh.start("17", line(200, "17"))
    wazuh.compress("16")
    # A compressed file from another day must never be mistaken for this stream.
    other = wazuh.root / "2026" / "Dec" / "ossec-archive-15.json.gz"
    with gzip.open(other, "wb") as output:
        output.write(b"".join(line(n, "15") for n in range(300)))
    restarted = forward.Forwarder(instance.config)
    delivered = drain(restarted, [])
    assert stream_numbers(delivered, stream) == [100, 101]
    entry, = ledger(restarted)
    assert entry["previous_source"]["origin"].endswith("ossec-archive-16.json.gz")
    assert entry["previous_source"]["verified"] == "head_sha256"
    assert list(restarted.rotated_dir.iterdir()) == []  # private copy removed after drain
    new = json.loads(restarted.state.read_text())["stream_id"]
    assert stream_numbers(delivered, new) == [200]


def test_lost_old_bytes_stop_for_review_and_inventory_reports_them(forward, tmp_path, wazuh):
    instance = forward.Forwarder(config(tmp_path, wazuh))
    checkpoint = json.loads(instance.state.read_text())
    wazuh.append(line(100))
    wazuh.start("17", line(200, "17"))
    wazuh.dated("16").unlink()  # deleted before anything could read it
    restarted = forward.Forwarder(instance.config)
    with pytest.raises(ValueError, match="rotated"):
        restarted.prepare()
    review = json.loads(restarted.review.read_text())
    assert review["reason"] == "ARCHIVES_ROTATED_OR_TRUNCATED"
    assert review["detail"]["cause"] == "ROTATED_FILE_NOT_FOUND"
    assert review["detail"]["offset"] == checkpoint["offset"]
    # The cursor is preserved exactly; nothing advanced or reset.
    assert json.loads(restarted.state.read_text()) == checkpoint
    report = forward.inventory(restarted)
    assert report["review"]["reason"] == "ARCHIVES_ROTATED_OR_TRUNCATED"
    assert report["source"]["same_stream"] is False
    assert report["previous_source"] is None
    # Signed heartbeat reports the stop to the service, never EOF.
    marks = []
    restarted.heartbeat(sender=lambda e: marks.append(
        verify_envelope(e, TOKEN, tmp_path / "auth.db")) or {"accepted": True})
    assert marks[-1]["healthy"] is False and marks[-1]["eof"] is False


def test_accept_gap_starts_new_stream_at_byte_zero_not_eof(forward, tmp_path, wazuh):
    instance = forward.Forwarder(config(tmp_path, wazuh))
    old = json.loads(instance.state.read_text())
    wazuh.start("17", line(200, "17") + line(201, "17"))
    wazuh.dated("16").unlink()
    with pytest.raises(ValueError):
        instance.prepare()
    with pytest.raises(SystemExit):
        forward.resume_rotated(instance, wazuh.dated("17"), "wrong file")  # head differs
    assert instance.review.exists()
    result = forward.accept_gap(instance, "Kien 17/12 09:00: ossec-archive-16 da bi xoa")
    assert result["new_initial_offset"] == 0
    assert not instance.review.exists()
    delivered = drain(forward.Forwarder(instance.config), [])
    assert [n for _, _, n in delivered] == [200, 201]  # nothing since rotation skipped
    events = [entry["event"] for entry in ledger(instance)]
    assert events == ["OPERATOR_ACCEPTED_GAP", "OPERATOR_REVIEW_CLOSED"]
    assert ledger(instance)[0]["note"].startswith("Kien")
    assert json.loads((instance.history / f"{old['stream_id']}.json").read_text()) == old
    assert any(p.name.startswith("review-") for p in instance.history.iterdir())


def test_legacy_checkpoint_resumes_from_operator_supplied_gzip(forward, tmp_path, wazuh):
    """State written before this fix has no fingerprint (the lab's current checkpoint)."""
    instance = forward.Forwarder(config(tmp_path, wazuh))
    legacy = json.loads(instance.state.read_text())
    for key in ("head_bytes", "head_sha256", "initial_offset"):
        legacy.pop(key)
    forward.atomic_json(instance.state, legacy)
    wazuh.append(line(100) + line(101))
    wazuh.start("17", line(200, "17"))
    wazuh.compress("16")
    restarted = forward.Forwarder(instance.config)
    with pytest.raises(ValueError):
        restarted.prepare()  # legacy state: a .gz is never trusted automatically
    gz = str(wazuh.dated("16")) + ".gz"
    result = forward.resume_rotated(restarted, gz, "Kien: tail of 16/12")
    assert result["verified"] == "line_boundary_only_legacy_state"
    assert result["unread_bytes"] == len(line(100) + line(101))
    delivered = drain(forward.Forwarder(instance.config), [])
    assert stream_numbers(delivered, legacy["stream_id"]) == [100, 101]
    assert [n for _, _, n in delivered][-1] == 200


def test_truncation_in_place_requires_review(forward, tmp_path, wazuh):
    instance = forward.Forwarder(config(tmp_path, wazuh))
    wazuh.path.write_bytes(line(1))  # copytruncate-style: same inode, shorter file
    with pytest.raises(ValueError):
        instance.prepare()
    review = json.loads(instance.review.read_text())
    assert review["detail"]["cause"] == "TRUNCATED_BELOW_CURSOR"


def test_unterminated_tail_is_reported_as_gap(forward, tmp_path, wazuh, capsys):
    instance = forward.Forwarder(config(tmp_path, wazuh))
    wazuh.append(line(100) + b'{"partial":')
    wazuh.start("17", line(200, "17"))
    drain(instance, [])
    entry, = ledger(instance)
    assert entry["unread_tail_bytes"] == len(b'{"partial":')
    assert '"status": "ARCHIVES_ROTATION_GAP"' in capsys.readouterr().out


def test_count_range_inventories_plain_and_gzip(forward, tmp_path, wazuh):
    start = wazuh.path.stat().st_size
    wazuh.append(line(100, stamp="00:10:00") + line(101, stamp="00:20:00"))
    plain = forward.count_range(wazuh.dated("16"), start, None)
    assert plain["records"] == 2 and plain["start_is_line_boundary"] is True
    assert plain["first_timestamp"].startswith("2026-12-16T00:10")
    wazuh.start("17")
    wazuh.compress("16")
    gz = forward.count_range(str(wazuh.dated("16")) + ".gz", start, None)
    assert gz["records"] == 2
    whole = forward.count_range(str(wazuh.dated("16")) + ".gz", 0, None)
    assert whole["records"] == 102
    cutoff = forward._timestamp(json.loads(line(0, stamp="00:15:00")))
    assert forward.count_range(
        str(wazuh.dated("16")) + ".gz", start, None, until=cutoff)["records"] == 1


def test_one_process_per_state_dir(forward, tmp_path, wazuh):
    instance = forward.Forwarder(config(tmp_path, wazuh))
    held = forward._run_lock(instance.root)
    try:
        with pytest.raises(SystemExit, match="stop the service"):
            forward._run_lock(instance.root)
    finally:
        held.close()
    forward._run_lock(instance.root).close()


def test_new_stream_is_accepted_by_live_transport(forward, live, tmp_path, wazuh, monkeypatch):
    """The service accepts the switched stream and marks only the rotation as a gap."""
    adapter = live.LiveAdapter(tmp_path / "live")
    instance = forward.Forwarder(config(tmp_path, wazuh))

    def transport(envelope):
        return adapter.transport(verify_envelope(envelope, TOKEN, tmp_path / "auth.db"))

    instance.heartbeat(sender=transport)
    first = json.loads(instance.state.read_text())["stream_id"]
    wazuh.start("17", line(200, "17"))
    drain(instance, [])
    instance.heartbeat(sender=transport)
    status = adapter.status()["transport"]
    assert status["latest"]["stream_id"] != first
    assert status["latest"]["healthy"] is True
    with adapter.connection() as db:
        reasons = [r[0] for r in db.execute("SELECT reason FROM transport_gaps")]
    assert reasons == ["live:transport_stream_changed"]


def test_units_stop_cleanly_on_review_exit():
    from pathlib import Path

    deploy = Path(__file__).resolve().parents[1] / "docs/lab-response/deploy"
    for script in ("install-forwarder.sh", "upgrade-forwarder.sh"):
        assert "RestartPreventExitStatus=2" in (deploy / script).read_text()


def test_live_lock_records_and_restores_holder(live, tmp_path):
    adapter = live.LiveAdapter(tmp_path / "live")
    assert adapter.lock_holder is None
    with adapter.timed_lock("ingest"):
        assert adapter.lock_holder["operation"] == "ingest"
        with adapter.timed_lock("finalize"):
            assert adapter.lock_holder["operation"] == "finalize"
        assert adapter.lock_holder["operation"] == "ingest"
    assert adapter.lock_holder is None

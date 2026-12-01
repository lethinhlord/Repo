"""Install a separately reviewed baseline in a new live state epoch.

Run only with the companion stopped, n8n paused and all leases closed. Original
state and private config are retained. No enrollment/token/policy changes.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import time
from contextlib import closing
from pathlib import Path, PurePosixPath

from .capture import backup, readonly
from .common import MODEL_SHA, file_hash, instant, load, save, utc


def rotate(private, staged, *, service_stopped=False):
    from ml.context import BaselineSnapshot, verify_baseline_capture

    if not service_stopped:
        raise ValueError("stop the companion and explicitly attest --service-stopped")
    private, staged = Path(private).resolve(), Path(staged).resolve()
    if not staged.is_relative_to(private) or staged == private / "context-baseline.json":
        raise ValueError("use a new staged baseline inside the existing private bundle")
    snapshot = BaselineSnapshot.model_validate(load(staged))
    source = staged.parent / "context-captures" / (snapshot.source_capture_sha256 + ".jsonl")
    verify_baseline_capture(snapshot, source.read_bytes())
    now = time.time()
    if not -5 <= now - instant(snapshot.captured_at.isoformat()) <= 3600:
        raise ValueError("review a fresh, separate native benign enrollment")
    if instant(snapshot.valid_until.isoformat()) <= now + 4 * 3600:
        raise ValueError("baseline must cover the planned session; do not edit valid_until")
    if (snapshot.valid_until - snapshot.captured_at).total_seconds() > 24 * 3600:
        raise ValueError("keep the original 24h enrollment TTL; do not extend it")
    config = load(private / "service.json")
    state_name = PurePosixPath(config["state_dir"])
    if not state_name.is_absolute() or state_name.parent != PurePosixPath("/state"):
        raise ValueError("expected one existing /state/<epoch> directory")
    old = (private / "state" / state_name.name).resolve()
    if old.parent != private / "state" or old.is_symlink():
        raise ValueError("unexpected state directory")
    if config["model_sha256"] != MODEL_SHA:
        raise ValueError("preserve the reviewed model")
    with readonly(old / "control.sqlite3") as db:
        mode = db.execute("SELECT value FROM settings WHERE key='mode'").fetchone()
        active = db.execute(
            "SELECT count(*) FROM jobs WHERE status NOT IN "
            "('ROLLED_BACK','NO_MUTATION','CANCELLED_UNDELIVERED','EXPIRED_UNDELIVERED')"
        ).fetchone()[0]
        if not mode or mode[0] != "SHADOW" or active:
            raise ValueError("require SHADOW and no unsettled jobs; never abandon a lease")
    # No destructive move/delete: preserve an exclusive backup before replacing
    # the two active pointers. Partial installation must be repaired while stopped.
    name = "eval-context-" + str(time.time_ns())
    retained = private / "context-backups" / name
    retained.mkdir(parents=True, exist_ok=False, mode=0o700)
    for filename in ("service.json", "context-baseline.json"):
        shutil.copyfile(private / filename, retained / filename)
        os.chmod(retained / filename, 0o600)
    destination = private / "state" / name
    destination.mkdir(mode=0o700)
    backup(old / "control.sqlite3", destination / "control.sqlite3")
    with closing(sqlite3.connect(destination / "control.sqlite3")) as db:
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("new control snapshot failed integrity check")
    capture = private / "context-captures" / source.name
    if capture.exists():
        if file_hash(capture) != file_hash(source):
            raise ValueError("existing baseline capture has conflicting bytes")
    else:
        capture.parent.mkdir(exist_ok=True)
        with capture.open("xb") as stream:
            stream.write(source.read_bytes())
            stream.flush()
            os.fsync(stream.fileno())
    config["state_dir"] = "/state/" + name
    save(retained / "new-service.json", config)
    with (retained / "new-baseline.json").open("xb") as stream:
        stream.write(staged.read_bytes())
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(retained / "new-service.json", 0o600)
    os.chmod(retained / "new-baseline.json", 0o600)
    # Keep the staged and backup files too. os.replace changes only the reviewed
    # active files; the complete old epoch remains in private/state.
    for source_name, target in (
        ("new-baseline.json", "context-baseline.json"),
        ("new-service.json", "service.json"),
    ):
        temporary = retained / (source_name + ".install")
        shutil.copyfile(retained / source_name, temporary)
        os.chmod(temporary, 0o600)
        os.replace(temporary, private / target)
    return {
        "version": "eval-context-rotation-v1",
        "at": utc(),
        "old_state_retained": state_name.name,
        "new_state": name,
        "baseline_sha256": file_hash(staged),
        "baseline_valid_until": snapshot.valid_until.isoformat(),
        "control_history_retained": True,
        "policy_model_credentials_unchanged": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private", type=Path, default=Path("/private"))
    parser.add_argument("--staged", type=Path, required=True)
    parser.add_argument("--service-stopped", action="store_true")
    args = parser.parse_args()
    import json

    print(
        json.dumps(
            rotate(args.private, args.staged, service_stopped=args.service_stopped), indent=2
        )
    )


if __name__ == "__main__":
    main()

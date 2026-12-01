from __future__ import annotations

import argparse
import csv
import hashlib
import json
import tarfile
import time
from pathlib import Path

from .common import (
    ENGINE,
    HOME,
    canonical,
    check_bucket,
    digest,
    file_hash,
    load,
    make_protocol,
    save,
    utc,
    verify_protocol,
)
from .registry import Registry


def within(root, relative):
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()) or path.is_symlink():
        raise ValueError("evidence path must stay within the evaluation workspace")
    return path


def cases(protocol, role):
    return [row for row in protocol["rows"] if row["role"] == role]


def commitments(registry, protocol, role):
    result = {row["slot"]: registry.get("CASE:" + row["slot"]) for row in cases(protocol, role)}
    if not all(result.values()):
        raise ValueError(
            "every registered slot must have captured evidence or an explicit terminal failure"
        )
    return result


def verify_files(root, entries):
    for entry in entries.values():
        if file_hash(within(root, entry["path"])) != entry["sha256"]:
            raise ValueError("committed evidence changed")
        verify_files(root, {str(i): e for i, e in enumerate(entry.get("artifacts", []))})


def check_freeze(root, registry, protocol):
    freeze = registry.get("FROZEN")
    if not freeze or file_hash(within(root, freeze["path"])) != freeze["sha256"]:
        raise ValueError("freeze is missing/changed; do not open locked test")
    document = load(within(root, freeze["path"]))
    validation = registry.get("VALIDATION_REPORT")
    if document["validation_report"] != validation or document["protocol_sha256"] != digest(
        protocol
    ):
        raise ValueError("freeze/validation commitments differ")
    verify_files(root, {"validation": validation})
    verify_files(root, commitments(registry, protocol, "validation"))
    return freeze


def start(root, registry, protocol, slot):
    from .capture import doctor

    selected = next((row for row in protocol["rows"] if row["slot"] == slot), None)
    if selected is None:
        raise ValueError("unknown registered slot")
    if registry.get("CASE:" + slot):
        raise ValueError("slot is terminal; never replace a score/OOD/review result")
    remaining = [
        row for row in cases(protocol, selected["role"]) if not registry.get("CASE:" + row["slot"])
    ]
    if remaining[0]["slot"] != slot:
        raise ValueError(
            "preserve the registered randomized order; next slot is " + remaining[0]["slot"]
        )
    frozen_at = None
    if selected["role"] == "locked_test":
        freeze = check_freeze(root, registry, protocol)
        frozen_at = load(within(root, freeze["path"]))["frozen_at"]
    if registry.get("TEST_RESERVED"):
        raise ValueError("locked test opening already consumed; no more collection changes")
    # Only one source activity at a time; a completed actor with missing observations
    # cannot be replaced. A second attempt is allowed only for a failed actor receipt.
    for row in protocol["rows"]:
        if row["slot"] == slot or registry.get("CASE:" + row["slot"]):
            continue
        if registry.get("START:" + row["slot"] + ":1"):
            raise ValueError("another slot is unresolved: " + row["slot"])
    attempt = 1
    existing = registry.get(f"START:{slot}:1")
    if existing:
        if not registry.get(f"ACTOR_FAILED:{slot}:1"):
            verify_files(root, {"start": existing})
            return load(within(root, existing["path"]))
        attempt = 2
    if registry.get(f"START:{slot}:{attempt}"):
        entry = registry.get(f"START:{slot}:{attempt}")
        verify_files(root, {"start": entry})
        return load(within(root, entry["path"]))
    if attempt > protocol["maximum_attempts"]:
        raise ValueError("attempt budget exhausted")
    doctor(Path("/private"), protocol, ENGINE, root)
    bucket = (int(time.time()) // 300 + 1) * 300
    if bucket - time.time() < 90:
        bucket += 300
    check_bucket(protocol, selected["role"], bucket, frozen_at=frozen_at)
    nonce = (
        selected["nonce"]
        if attempt == 1
        else hashlib.sha256((selected["nonce"] + ":attempt2").encode()).hexdigest()[:32]
    )
    spec = {key: selected[key] for key in ("slot", "opaque_id", "profile")}
    spec.update(
        nonce=nonce,
        attempt=attempt,
        windows_ip=protocol["windows_ip"],
        peer_ip=protocol["peer_ip"],
        hostname=protocol["hostname"],
        port=protocol["port"],
        bucket_start=bucket,
        not_before=bucket + 15,
        must_start_by=bucket + 60,
        http_script_sha256=file_hash(HOME / "Invoke-EvaluationHttp.ps1"),
        tool_sha256=protocol["tool_sha256"],
    )
    path = root / "exports" / (nonce + ".json")
    save(path, spec)
    registry.put(
        f"START:{slot}:{attempt}", {"path": str(path.relative_to(root)), "sha256": file_hash(path)}
    )
    return spec


def current_spec(root, registry, slot):
    key = f"START:{slot}:2" if registry.get(f"START:{slot}:2") else f"START:{slot}:1"
    entry = registry.get(key)
    if not entry:
        raise ValueError("register start before native activity")
    verify_files(root, {"start": entry})
    return load(within(root, entry["path"]))


def collection_environment(protocol):
    from .capture import context
    from .common import verify_engine

    verify_engine(ENGINE)
    # Covers the interval after the last capture too. This reads native control
    # state only, never TEST examples/scores, before consuming the opening.
    context("/private", protocol)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Frozen native A/B/C evaluation; never dispatch actions"
    )
    parser.add_argument("--workspace", type=Path, default=Path("/evaluation-data"))
    parser.add_argument("--registry", type=Path, default=Path("/evaluation-registry"))
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--validation-date")
    plan.add_argument("--test-date")
    plan.add_argument(
        "--overnight-until", help="end of a prospective single session, ISO time with UTC offset"
    )
    plan.add_argument("--windows-ip", required=True)
    plan.add_argument("--peer-ip", required=True)
    commands.add_parser("doctor")
    commands.add_parser("status")
    commands.add_parser("next")
    host = commands.add_parser("host-check")
    host.add_argument("--file", required=True)
    begin = commands.add_parser("start")
    begin.add_argument("--slot", required=True)
    collect = commands.add_parser("capture")
    collect.add_argument("--slot", required=True)
    collect.add_argument("--actor", required=True)
    collect.add_argument("--peer-log")
    failed = commands.add_parser("actor-failed")
    failed.add_argument("--slot", required=True)
    failed.add_argument("--actor", required=True)
    failed_capture = commands.add_parser("capture-failed")
    failed_capture.add_argument("--slot", required=True)
    failed_capture.add_argument("--actor", required=True)
    failed_capture.add_argument("--reason-file", required=True)
    for name in ("validate", "freeze", "test", "check", "bundle"):
        sub = commands.add_parser(name)
        if name == "test":
            sub.add_argument("--open-locked-test-once", action="store_true")
    args = parser.parse_args(argv)
    root = args.workspace.absolute()
    if args.registry.resolve().is_relative_to(root.resolve()):
        raise ValueError("registry must be outside the disposable workspace/results")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.command == "plan":
        if any(root.iterdir()):
            raise ValueError("use an empty, new evaluation workspace")
        protocol = make_protocol(
            "/private",
            args.validation_date,
            args.test_date,
            args.windows_ip,
            args.peer_ip,
            overnight_until=args.overnight_until,
        )
        (root / ".sqlite-tmp").mkdir(mode=0o700)
        save(root / "protocol.json", protocol)
        registry = Registry(args.registry, protocol, create=True)
        with (root / "schedule.csv").open("x", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            period = "session_end_utc" if "session_end" in protocol else "utc_date"
            writer.writerow(("slot", "role", period, "family", "ground_truth", "profile"))
            for row in protocol["rows"]:
                writer.writerow(
                    (
                        row["slot"],
                        row["role"],
                        protocol.get("session_end") or protocol["registered_days"][row["role"]],
                        row["family"],
                        row["label"],
                        row["profile"]["name"],
                    )
                )
        print(
            json.dumps(
                {
                    "experiment_id": protocol["experiment_id"],
                    "protocol_sha256": digest(protocol),
                    "registered": 32,
                }
            )
        )
        return
    protocol = verify_protocol(root)
    (root / ".sqlite-tmp").mkdir(exist_ok=True, mode=0o700)
    registry = Registry(args.registry, protocol)
    if args.command == "doctor":
        from .capture import doctor

        print(json.dumps(doctor("/private", protocol, ENGINE, root), indent=2))
    elif args.command == "host-check":
        from .capture import check_host

        report = load(within(root, args.file))
        check_host(report, protocol)
        destination = root / "host-preflight" / (report["observed_at"].replace(":", "-") + ".json")
        save(destination, report)
        print(json.dumps({"host_preflight_imported": str(destination.relative_to(root))}))
    elif args.command == "next":
        pending = [row for row in protocol["rows"] if not registry.get("CASE:" + row["slot"])]
        if not pending:
            print(json.dumps({"collection_complete": True, "next": None}))
        else:
            row = pending[0]
            print(
                json.dumps(
                    {
                        "next": row["slot"],
                        "actor_vm": "Kali" if row["family"] == "account" else "Windows",
                        **(
                            {"session_end_utc": protocol["session_end"]}
                            if "session_end" in protocol
                            else {"utc_date": protocol["registered_days"][row["role"]]}
                        ),
                        "role": row["role"],
                    }
                )
            )
    elif args.command == "status":
        print(
            json.dumps(
                {
                    "registered": 32,
                    "captured_or_terminal": {
                        role: sum(
                            bool(registry.get("CASE:" + row["slot"]))
                            for row in cases(protocol, role)
                        )
                        for role in ("validation", "locked_test")
                    },
                    "validation_evaluated": bool(registry.get("VALIDATION_REPORT")),
                    "frozen": bool(registry.get("FROZEN")),
                    "test_opened": bool(registry.get("TEST_RESERVED")),
                    "test_reported": bool(registry.get("TEST_REPORT")),
                    "actual_actions": False,
                },
                indent=2,
            )
        )
    elif args.command == "start":
        spec = start(root, registry, protocol, args.slot)
        entry = registry.get(f"START:{spec['slot']}:{spec['attempt']}")
        print(
            json.dumps(
                {
                    "spec": spec,
                    "sha256": entry["sha256"],
                    "activity_utc": utc(spec["not_before"]),
                    "actor_output_filename": spec["nonce"] + ".actor.json",
                },
                indent=2,
            )
        )
    elif args.command == "actor-failed":
        spec = current_spec(root, registry, args.slot)
        actor = load(within(root, args.actor))
        if actor.get("completed") or actor.get("nonce", actor.get("run_nonce")) != spec["nonce"]:
            raise ValueError(
                "only an actual failed actor receipt can authorize one technical retry"
            )
        path = root / "failed" / f"{args.slot}-{spec['attempt']}.json"
        save(path, actor)
        registry.put(
            f"ACTOR_FAILED:{args.slot}:{spec['attempt']}",
            {"sha256": file_hash(path), "path": str(path.relative_to(root))},
        )
        if spec["attempt"] == protocol["maximum_attempts"]:
            destination = root / "cases" / args.slot / "case.json"
            save(
                destination,
                {
                    "slot": spec["slot"],
                    "opaque_id": spec["opaque_id"],
                    "actor": actor,
                    "record": None,
                    "raw": [],
                    "core": [],
                    "process_context": [],
                    "terminal_actor_failure": True,
                },
            )
            registry.put(
                "CASE:" + args.slot,
                {"path": str(destination.relative_to(root)), "sha256": file_hash(destination)},
            )
        print(
            "Failed actor retained. Retry only if attempt budget remains; no score was evaluated."
        )
    elif args.command == "capture-failed":
        spec = current_spec(root, registry, args.slot)
        if registry.get("CASE:" + args.slot):
            raise ValueError("case already terminal")
        actor = load(within(root, args.actor))
        reason = within(root, args.reason_file).read_text(encoding="utf-8")
        if (
            not actor.get("completed")
            or actor.get("nonce", actor.get("run_nonce")) != spec["nonce"]
            or not reason.strip()
        ):
            raise ValueError("completed actor receipt and original capture error log required")
        if time.time() < spec["bucket_start"] + 480:
            raise ValueError("capture window remains open; retry capture only, never the actor")
        destination = root / "cases" / args.slot / "case.json"
        save(
            destination,
            {
                "slot": spec["slot"],
                "opaque_id": spec["opaque_id"],
                "actor": actor,
                "record": None,
                "terminal_capture_failure": True,
                "failure": reason,
                "original_error_sha256": file_hash(within(root, args.reason_file)),
                "bucket_start": spec["bucket_start"],
            },
        )
        registry.put(
            "CASE:" + args.slot,
            {"path": str(destination.relative_to(root)), "sha256": file_hash(destination)},
        )
        print("Capture failure retained as UNAVAILABLE; no actor rerun and no PASS claim.")
    elif args.command == "capture":
        from .capture import capture_case

        spec = current_spec(root, registry, args.slot)
        if registry.get("CASE:" + args.slot):
            raise ValueError("case already terminal; do not overwrite")
        receipt = capture_case(
            "/private",
            protocol,
            spec,
            within(root, args.actor),
            within(root, args.peer_log) if args.peer_log else None,
            root,
            ENGINE,
        )
        registry.put("CASE:" + args.slot, receipt)
        print(json.dumps(receipt, indent=2))
    elif args.command == "validate":
        from .benchmark import evaluate

        entries = commitments(registry, protocol, "validation")
        collection_environment(protocol)
        registry.put("VALIDATION_RESERVED", {"cases": entries})
        receipt = evaluate(root, protocol, "validation", entries, ENGINE)
        registry.put("VALIDATION_REPORT", receipt)
        print(json.dumps(receipt))
    elif args.command == "freeze":
        validation = registry.get("VALIDATION_REPORT")
        if not validation:
            raise ValueError("validate first; preserve every outcome including low scores/OOD")
        verify_files(root, {"validation": validation})
        verify_files(root, commitments(registry, protocol, "validation"))
        if any(registry.get(f"START:{row['slot']}:1") for row in cases(protocol, "locked_test")):
            raise ValueError("test activity already started; never retroactively freeze")
        destination = root / "FROZEN.json"
        save(
            destination,
            {
                "protocol_sha256": digest(protocol),
                "validation_report": validation,
                "threshold_policy": protocol["threshold_policy"],
                "frozen_at": utc(),
            },
        )
        registry.put("FROZEN", {"path": "FROZEN.json", "sha256": file_hash(destination)})
        print("FROZEN: unchanged native v1.0.3 model/policy; validation is check-only.")
    elif args.command == "test":
        if not args.open_locked_test_once:
            raise ValueError("explicit --open-locked-test-once required")
        freeze = check_freeze(root, registry, protocol)
        entries = commitments(registry, protocol, "locked_test")
        collection_environment(protocol)
        # Reservation precedes even case-file hash reads and model initialization.
        registry.put("TEST_RESERVED", {"cases": entries})
        from .benchmark import evaluate

        receipt = evaluate(
            root,
            protocol,
            "locked_test",
            entries,
            ENGINE,
            frozen_at=load(within(root, freeze["path"]))["frozen_at"],
        )
        registry.put("TEST_REPORT", receipt)
        print(json.dumps(receipt))
    elif args.command == "check":
        entries = {row["slot"]: registry.get("CASE:" + row["slot"]) for row in protocol["rows"]}
        verify_files(root, {k: v for k, v in entries.items() if v})
        for name in ("VALIDATION_REPORT", "TEST_REPORT", "FROZEN"):
            if registry.get(name):
                verify_files(root, {name: registry.get(name)})
        print(
            json.dumps(
                {
                    "case_hashes_checked": sum(bool(v) for v in entries.values()),
                    "registry_chain": "PASS",
                    "test_report": bool(registry.get("TEST_REPORT")),
                }
            )
        )
    elif args.command == "bundle":
        files = sorted(
            path
            for path in root.rglob("*")
            if path.is_file() and path.relative_to(root).parts[0] != "handover"
        )
        if any(path.is_symlink() for path in files):
            raise ValueError("symlink evidence is not supported")
        manifest = {str(path.relative_to(root)): file_hash(path) for path in files}
        output_root = root / "handover"
        output_root.mkdir(exist_ok=True)
        output = output_root / (
            "EVAL-HANDOFF-" + protocol["experiment_id"] + "-" + str(time.time_ns()) + ".tar.gz"
        )
        with output.open("xb") as stream, tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for path in files:
                archive.add(path, arcname=str(path.relative_to(root)), recursive=False)
            import io

            ledger = {
                "events": registry.db.execute(
                    "SELECT kind,body FROM events ORDER BY id"
                ).fetchall(),
                "anchor": load(registry.anchor),
                "head": load(registry.head),
                "files": manifest,
            }
            data = canonical(ledger) + b"\n"
            member = tarfile.TarInfo("handover-manifest.json")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        save(
            output.with_suffix(output.suffix + ".sha256.json"),
            {"file": output.name, "sha256": file_hash(output)},
        )
        print(
            json.dumps(
                {
                    "archive": str(output),
                    "sha256": file_hash(output),
                    "files": len(files),
                    "test_report_present": bool(registry.get("TEST_REPORT")),
                }
            )
        )


if __name__ == "__main__":
    main()

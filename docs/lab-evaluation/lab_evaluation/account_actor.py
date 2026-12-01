"""Bounded native SMB actor. Credentials stay in memory; no inference/action API."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import time
from pathlib import Path

from .common import check_actor_spec, file_hash, load, save, tool_hash, utc


def authenticate(spec, user, password, expected, factory, session_error):
    conn = factory(spec["hostname"], spec["windows_ip"], sess_port=445, timeout=4)
    authenticated = False
    try:
        try:
            conn.login(user, password, "", ntlmFallback=False)
            authenticated = True
            if expected != "success" or conn.isGuestSession():
                raise ValueError("unexpected successful/guest authentication")
        except session_error as exc:
            if expected != "fail" or exc.getErrorCode() not in {0xC000006D, 0xC000006A}:
                raise ValueError(
                    "unexpected authentication status; do not bypass account policy"
                ) from exc
        return "success" if authenticated else "fail"
    finally:
        try:
            if authenticated:
                conn.logoff()
        finally:
            conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frozen", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if file_hash(args.frozen) != args.sha256.lower():
        raise ValueError("frozen export transport hash mismatch")
    spec = load(args.frozen)
    check_actor_spec(spec)
    if spec["profile"]["kind"] != "account" or spec["tool_sha256"] != tool_hash():
        raise ValueError("wrong actor/tool version")
    if args.output.exists():
        raise FileExistsError("preserve the prior actor receipt")
    from impacket.smbconnection import SessionError, SMBConnection

    report = {
        "version": "native-evaluation-account-v1",
        "nonce": spec["nonce"],
        "started_at": None,
        "ended_at": None,
        "completed": False,
        "precheck": [],
        "requests": [],
    }
    passwords = {}
    try:
        for user in ("datn_lab01", "datn_lab02", "datn_lab03"):
            passwords[user] = getpass.getpass("Disposable lab password for " + user + ": ")
        for user, password in passwords.items():
            if time.time() >= spec["bucket_start"] - 10:
                raise ValueError("credential precheck must finish outside the actor bucket")
            authenticate(spec, user, password, "success", SMBConnection, SessionError)
            report["precheck"].append({"user": user, "at": utc(), "success": True})
        while time.time() < spec["not_before"]:
            time.sleep(min(5, spec["not_before"] - time.time()))
        if time.time() > spec["must_start_by"]:
            raise ValueError("missed frozen actor start deadline")
        report["started_at"] = utc()
        previous = time.monotonic()
        for index, action in enumerate(spec["profile"]["actions"]):
            scheduled = previous + (spec["profile"]["gaps"][index - 1] if index else 0)
            if scheduled > time.monotonic():
                time.sleep(scheduled - time.monotonic())
            if time.monotonic() - scheduled > 2:
                raise ValueError("missed native account schedule")
            previous = time.monotonic()
            user, expected = action.split(":")
            password = passwords[user] + (
                "__DATN_WRONG_" + spec["nonce"] if expected == "fail" else ""
            )
            started = utc()
            actual = authenticate(spec, user, password, expected, SMBConnection, SessionError)
            password = None
            report["requests"].append(
                {
                    "sequence": index + 1,
                    "user": user,
                    "started_at": started,
                    "ended_at": utc(),
                    "actual": actual,
                }
            )
        time.sleep(5)
        report["completed"] = True
    finally:
        passwords.clear()
        report["ended_at"] = utc()
        save(args.output, report)
    print(
        json.dumps(
            {
                "saved": str(args.output),
                "completed": report["completed"],
                "sha256": hashlib.sha256(args.output.read_bytes()).hexdigest(),
            }
        )
    )


if __name__ == "__main__":
    main()

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import random
import re
from datetime import UTC, date, datetime
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent
HOME = PACKAGE.parent
ENGINE = Path(__file__).resolve().parents[3]
MODEL_SHA = "1831f7125e68944f8426467a29b9e4efec33f33eb7ae346318bb9467f966b0d0"
VERSION = "prospective-lab-evaluation-v1"
STRATA = (("account", 0), ("account", 1), ("c2", 0), ("c2", 1))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def file_hash(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save(path, value):
    """Exclusive publication: a previous case, freeze or report is never overwritten."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(canonical(value) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def load(path):
    return json.loads(Path(path).read_bytes())


def save_text(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())


def instant(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timezone is required")
    return parsed.timestamp()


def utc(value=None):
    return (
        datetime.fromtimestamp(value, UTC).isoformat()
        if value is not None
        else datetime.now(UTC).isoformat()
    )


def private_ip(value):
    parsed = ipaddress.IPv4Address(value)
    if not any(
        parsed in ipaddress.ip_network(net)
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("only an enrolled RFC1918 lab address is allowed")
    if int(parsed) & 255 in {0, 255}:
        raise ValueError("network/broadcast-like address is not allowed")
    return str(parsed)


def tool_hash():
    paths = sorted(
        [*PACKAGE.glob("*.py"), *HOME.glob("*.ps1"), HOME / "runtime-pins.json", HOME / "eval.sh"]
    )
    return digest({str(p.relative_to(HOME)): file_hash(p) for p in paths})


def verify_engine(root):
    root = Path(root)
    pins = load(HOME / "runtime-pins.json")
    changed = [
        name
        for name, value in pins["files"].items()
        if not (root / name).is_file() or file_hash(root / name) != value
    ]
    if changed:
        raise ValueError("runtime differs from reviewed v1.0.3: " + ",".join(changed))
    return pins["source_commit"]


def schedule(family, label, repetition, role):
    """Predeclared bounded variants, not parameter selection after seeing predictions."""
    shift = 0 if role == "validation" else 1
    if family == "account":
        user = f"datn_lab0{1 + repetition % 3}"
        if label == 0 and repetition % 2 == 0:
            actions = [f"{user}:fail"] * (1 + shift) + [f"{user}:success"] * 2
            title = "legitimate-credential-recovery"
        elif label == 0:
            actions = [
                "datn_lab01:success",
                "datn_lab02:success",
                "datn_lab01:fail",
                "datn_lab01:success",
                "datn_lab02:success",
            ]
            title = "legitimate-multiaccount-maintenance"
        elif repetition % 2 == 0:
            actions = [f"{user}:fail"] * (5 + shift) + [f"{user}:success"]
            title = "authorized-guessing-emulation"
        else:
            actions = [f"datn_lab0{u}:fail" for _ in range(2) for u in (1, 2, 3)]
            actions += ["datn_lab01:success"]
            title = "authorized-spray-emulation"
        gaps = [float((2 + shift) if label == 0 else (1 + shift))] * (len(actions) - 1)
        users = sorted({action.split(":")[0] for action in actions})
        return {
            "kind": "account",
            "name": title,
            "accounts": users,
            "actions": actions,
            "gaps": gaps,
        }
    methods = ["GET", "POST", "POST", "GET", "GET", "POST", "POST", "GET"]
    gaps = [2, 3, 9, 2, 3, 9, 2] if not shift else [3, 2, 8, 3, 2, 9, 3]
    title = "legitimate-irregular-api"
    if label or repetition % 2:
        methods = ["GET", "POST"] * 4
        if label:
            gaps = [4, 5, 4, 5, 4, 5, 4] if repetition % 2 == 0 else [2, 9, 3, 8, 2, 11, 4]
            gaps = [value + shift for value in gaps]
            title = "authorized-beacon-emulation"
        else:
            gaps = [3, 8, 3, 7, 4, 9, 2] if not shift else [4, 7, 2, 9, 3, 8, 3]
            title = "hard-benign-alternating-api"
    uploads = []
    count = 0
    for method in methods:
        if method == "POST":
            uploads.append(512 if count % 2 == 0 else 1024)
            count += 1
        else:
            uploads.append(0)
    return {
        "kind": "http",
        "name": title,
        "methods": methods,
        "uploads": uploads,
        "gaps": gaps,
        "response_bytes": 512,
    }


def check_bucket(protocol, role, bucket, *, frozen_at=None):
    if "session_end" in protocol:
        if bucket < instant(protocol["created_at"]) or bucket + 480 > instant(
            protocol["session_end"]
        ):
            raise ValueError("observation/capture window falls outside the registered session")
        if role == "locked_test" and (frozen_at is None or bucket < instant(frozen_at)):
            raise ValueError("overnight TEST observation must follow the validation freeze")
    elif (
        datetime.fromtimestamp(bucket, UTC).date().isoformat() != protocol["registered_days"][role]
    ):
        raise ValueError("case UTC group differs from the registered partition")


def make_protocol(
    private, validation_date, test_date, windows_ip, peer_ip, now=None, *, overnight_until=None
):
    now = now or datetime.now(UTC)
    if overnight_until is not None:
        if validation_date is not None or test_date is not None:
            raise ValueError("choose one overnight session or two UTC dates")
        end = instant(overnight_until)
        if not 0 < end - now.timestamp() <= 24 * 3600:
            raise ValueError("overnight deadline must be in the future within 24 hours")
        calendar = {"session_end": utc(end)}
    else:
        if not validation_date or not test_date:
            raise ValueError("provide both UTC dates or --overnight-until with a time zone")
        dates = [date.fromisoformat(value) for value in (validation_date, test_date)]
        if not date(2026, 12, 1) < dates[0] < dates[1] or dates[0] < now.date():
            raise ValueError(
                "use two new ordered UTC dates after 2026-12-01; do not reuse reviewed days"
            )
        calendar = {"registered_days": {"validation": validation_date, "locked_test": test_date}}
    private = Path(private)
    config, sources = load(private / "service.json"), load(private / "sources.yaml")
    if len(config["endpoints"]) != 1:
        raise ValueError("this four-VM protocol requires exactly one enrolled Windows endpoint")
    policy = config["endpoints"][0]["policy"]
    windows_ip, peer_ip = private_ip(windows_ip), private_ip(peer_ip)
    if windows_ip not in sources["windows_source_ips"] or peer_ip not in policy["allowed_ips"]:
        raise ValueError("data-plane IP/peer must match existing enrollment")
    if config["model_sha256"] != MODEL_SHA or config.get("probability_floor", 0.9) != 0.9:
        raise ValueError("preserve the reviewed model and probability floor")
    if config.get("risk_floor", 0.65) != 0.65:
        raise ValueError("preserve the reviewed risk floor")
    protocol = {
        "version": VERSION,
        "experiment_id": os.urandom(16).hex(),
        "created_at": now.isoformat(),
        "tool_sha256": tool_hash(),
        "model_sha256": MODEL_SHA,
        "source_release": "lab-response-v1.0.3",
        "source_config_sha256": file_hash(private / "sources.yaml"),
        "training_groups": ["2026-11-25", "2026-11-26", "2026-11-27"],
        "counts": {"train_existing": 48, "validation": 16, "locked_test": 16},
        "threshold_policy": "FIXED_V103_DEVELOPMENT_OOF_VALIDATION_CHECK_ONLY_NO_TUNING",
        "context_policy": (
            "SAME_THREE_ACCOUNTS_AND_CURL_PEER_BENIGN_ENROLLMENT_ONLY; "
            "DAILY_REFRESH_IF_EXPIRED; NO_SCORE_DRIVEN_HISTORY"
        ),
        "maximum_baseline_ttl_hours": 24,
        "rule_severity_threshold": 7,
        "probability_floor": 0.9,
        "risk_floor": 0.65,
        "sources": sources,
        "policy": policy,
        "asset_bindings": config["asset_bindings"],
        "windows_ip": windows_ip,
        "peer_ip": peer_ip,
        "port": 8081,
        "hostname": policy["hostname"],
        "endpoint_id": policy["endpoint_id"],
        **calendar,
        "real_actions": False,
        "ti": "UNKNOWN",
        "maximum_attempts": 2,
        "confidence_intervals": None,
        "uncertainty": (
            "SMALL_SINGLE_HOST_ONE_SESSION_NO_BETWEEN_DAY_ASSESSMENT"
            if overnight_until is not None
            else "SMALL_SINGLE_HOST_TWO_DAY_ASSESSMENT"
        ),
        "rows": [],
    }
    for role in ("validation", "locked_test"):
        items = []
        for family, label in STRATA:
            for rep in range(4):
                items.append(
                    {
                        "role": role,
                        "family": family,
                        "label": label,
                        "profile": schedule(family, label, rep, role),
                        "opaque_id": os.urandom(12).hex(),
                        "nonce": os.urandom(16).hex(),
                    }
                )
        random.Random(42 if role == "validation" else 101).shuffle(items)
        for index, item in enumerate(items, 1):
            item["slot"] = ("V" if role == "validation" else "T") + f"{index:02}"
        protocol["rows"].extend(items)
    return protocol


def verify_protocol(workspace):
    protocol = load(Path(workspace) / "protocol.json")
    if protocol["version"] != VERSION or protocol["tool_sha256"] != tool_hash():
        raise ValueError("protocol/tool changed; keep original files and registry")
    return protocol


def check_actor_spec(spec):
    p = spec["profile"]
    private_ip(spec["windows_ip"])
    private_ip(spec["peer_ip"])
    if not re.fullmatch(r"[a-f0-9]{32}", spec["nonce"]):
        raise ValueError("opaque nonce required")
    gaps = p["gaps"]
    if any(type(g) not in (int, float) or not math.isfinite(g) or g < 0.7 for g in gaps):
        raise ValueError("invalid bounded native schedule")
    count = len(p["actions"] if p["kind"] == "account" else p["methods"])
    if len(gaps) != count - 1 or sum(gaps) > 180 or not 1 <= count <= 16:
        raise ValueError("native schedule exceeds one clean bucket")
    if p["kind"] == "account":
        if not set(p["accounts"]) <= {"datn_lab01", "datn_lab02", "datn_lab03"}:
            raise ValueError("only disposable lab accounts are allowed")
        if any(
            a.split(":")[0] not in p["accounts"] or a.split(":")[1] not in {"success", "fail"}
            for a in p["actions"]
        ):
            raise ValueError("invalid account action")
    elif p["kind"] != "http" or count != 8 or p["response_bytes"] != 512:
        raise ValueError("invalid native HTTP profile")
    elif (
        len(p["uploads"]) != count
        or any(
            method not in {"GET", "POST"}
            or (method == "GET" and body != 0)
            or (method == "POST" and body not in {512, 1024})
            for method, body in zip(p["methods"], p["uploads"], strict=True)
        )
        or sum(gaps) > 60
    ):
        raise ValueError("invalid bounded native HTTP method/body schedule")

"""Independent labelled synthetic reliability check for the frozen lab detector.

Measurement only. It changes no threshold, model, window or policy. Every case is a
synthetic Wazuh alert (Windows Security 4624/4625, Sysmon 1/3, Suricata http/flow);
no password, hash, token or real host data is generated. Cases pass through the real
feature pipeline (ml.feature_pipeline / ml.http_pipeline), the deployed model archive
(docs/lab-response/assets/model.tar.gz, SHA-256 pinned below) and the deployed OOD
range check (lab_runtime.service.support_violations).

Labels come from the generator's intent (benign administration vs. abusive
authentication / beaconing), never from the model. Scenario mixes are a design choice,
so pooled precision/FPR depend on the mix; per-scenario alert rates do not.

    python docs/reliability-eval/evaluate_synthetic.py --out /tmp/reliability
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import random
import sys
import tarfile
from collections import Counter, OrderedDict
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "docs/lab-response"))

import yaml  # noqa: E402
from lab_runtime.service import support_violations  # noqa: E402

from api.app.contracts import WazuhAlert  # noqa: E402
from ml.feature_pipeline import aggregate_wazuh_alerts  # noqa: E402
from ml.http_pipeline import aggregate_http_alerts  # noqa: E402

ARCHIVE = ROOT / "docs/lab-response/assets/model.tar.gz"
MODEL_SHA256 = "1831f7125e68944f8426467a29b9e4efec33f33eb7ae346318bb9467f966b0d0"
CFG = yaml.safe_load((ROOT / "config/collection-sources.yaml").read_text(encoding="utf-8"))

_spec = importlib.util.spec_from_file_location(
    "saved_predict", ROOT / "docs/development-runtime/predict.py"
)
_saved = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_saved)
PAYLOAD, SCHEMA = _saved.load_archive(ARCHIVE, MODEL_SHA256)
with tarfile.open(ARCHIVE) as _archive:
    EDA = json.load(_archive.extractfile("development-model/eda_train.json"))


def predict(family, features):
    row = {"family": family, "features": features}
    result = _saved.predict_records(PAYLOAD, SCHEMA, [row])[0]
    order = PAYLOAD["families"][family]["feature_order"]
    result["ood"] = support_violations(row, EDA, order)
    return result


# ------------------------------------------------------------------ account cases
SID = {"datn_lab01": 1001, "datn_lab02": 1002, "datn_lab03": 1003, "alice": 1004, "bob": 1005}
KALI, LAN, CONSOLE = "10.40.0.10", "10.20.0.50", "127.0.0.1"


def windows_logon(index, at, event_id, user, logon_type, ip):
    eventdata = {
        "targetUserName": user, "logonType": str(logon_type), "ipAddress": ip,
        "targetUserSid": f"S-1-5-21-1-2-3-{SID.get(user, 1100)}",
        "targetDomainName": "WIN11-TARGET",
    }
    return WazuhAlert.model_validate({
        "id": f"acct-{index}", "timestamp": at.isoformat(),
        "rule": {"id": "synthetic", "level": 3 if event_id == 4624 else 5},
        "agent": {"id": "001", "name": "WIN11-TARGET"},
        "data": {"win": {"system": {
            "eventID": str(event_id), "eventRecordID": str(index), "systemTime": at.isoformat(),
            "providerName": "Microsoft-Windows-Security-Auditing", "channel": "Security",
        }, "eventdata": eventdata}},
    })


def steps(items):
    """(gap_before_seconds, success, user, logon_type, source) -> absolute offsets."""
    offset, result = 0.0, []
    for gap, ok, user, logon_type, ip in items:
        offset += gap
        result.append((offset, ok, user, logon_type, ip))
    return result


def u(rng, low, high):
    return round(rng.uniform(low, high), 3)


U1 = "datn_lab01"
ACCOUNT = OrderedDict({
    "B01 console logon, admin split token (2x4624 <1s) [A03]": (0, lambda r: steps(
        [(0, 1, U1, 2, CONSOLE), (u(r, 0, .9), 1, U1, 2, CONSOLE)])),
    "B02 single console logon (1x4624)": (0, lambda r: steps([(0, 1, U1, 2, CONSOLE)])),
    "B03 single SMB share access (1x4624 type 3)": (0, lambda r: steps([(0, 1, U1, 3, LAN)])),
    "B04 one typo then success, console": (0, lambda r: steps(
        [(0, 0, U1, 2, CONSOLE), (u(r, 4, 15), 1, U1, 2, CONSOLE)])),
    "B05 two typos then success @20s (training-like)": (0, lambda r: steps(
        [(0, 0, U1, 2, CONSOLE), (u(r, 15, 25), 0, U1, 2, CONSOLE),
         (u(r, 15, 25), 1, U1, 2, CONSOLE)])),
    "B06 RDP logon + reconnect": (0, lambda r: steps(
        [(0, 1, U1, 10, LAN), (u(r, 40, 180), 1, U1, 10, LAN)])),
    "B07 mapped drive reconnects (4x type 3, minutes)": (0, lambda r: steps(
        [(0, 1, U1, 3, LAN)] + [(u(r, 30, 70), 1, U1, 3, LAN) for _ in range(3)])),
    "B08 stale saved password (3 fails @60s)": (0, lambda r: steps(
        [(0, 0, U1, 3, LAN)] + [(u(r, 50, 80), 0, U1, 3, LAN) for _ in range(2)])),
    "B09 shared kiosk, 3 users @30s": (0, lambda r: steps(
        [(0, 1, "alice", 2, CONSOLE), (u(r, 25, 40), 1, "bob", 2, CONSOLE),
         (u(r, 25, 40), 1, U1, 2, CONSOLE)])),
    "B10 SMB session burst (4x4624 type 3 in 2s)": (0, lambda r: steps(
        [(0, 1, U1, 3, LAN)] + [(u(r, .1, .6), 1, U1, 3, LAN) for _ in range(3)])),
    "B11 admin console after 1 typo (fail + 2x4624)": (0, lambda r: steps(
        [(0, 0, U1, 2, CONSOLE), (u(r, 5, 12), 1, U1, 2, CONSOLE),
         (u(r, 0, .5), 1, U1, 2, CONSOLE)])),
    "M01 SMB guessing 9 fail + 2 success ~1s (netexec-like)": (1, lambda r: steps(
        [(0, 0, U1, 3, KALI)] + [(u(r, .5, 1.5), 0, U1, 3, KALI) for _ in range(8)]
        + [(u(r, .5, 1.5), 1, U1, 3, KALI), (u(r, 0, .3), 1, U1, 3, KALI)])),
    "M02 SMB 3 fail + 1 success in ~6s": (1, lambda r: steps(
        [(0, 0, U1, 3, KALI), (u(r, 1, 3), 0, U1, 3, KALI), (u(r, 1, 3), 0, U1, 3, KALI),
         (u(r, 1, 3), 1, U1, 3, KALI)])),
    "M03 low-and-slow guessing 6 fails @40s": (1, lambda r: steps(
        [(0, 0, U1, 3, KALI)] + [(u(r, 35, 45), 0, U1, 3, KALI) for _ in range(5)])),
    "M04 password spray, 3 accounts x1 fail": (1, lambda r: steps(
        [(0, 0, U1, 3, KALI), (u(r, 2, 5), 0, "datn_lab02", 3, KALI),
         (u(r, 2, 5), 0, "datn_lab03", 3, KALI)])),
    "M05 spray 5 accounts + 1 success": (1, lambda r: steps(
        [(0 if i == 0 else u(r, 1, 3), 0, name, 3, KALI)
         for i, name in enumerate(["datn_lab01", "datn_lab02", "datn_lab03", "alice", "bob"])]
        + [(u(r, 1, 3), 1, "bob", 3, KALI)])),
    "M06 console brute 5 fail + success @2s": (1, lambda r: steps(
        [(0, 0, U1, 2, CONSOLE)] + [(u(r, 1.5, 2.5), 0, U1, 2, CONSOLE) for _ in range(4)]
        + [(u(r, 1.5, 2.5), 1, U1, 2, CONSOLE)])),
    "M07 RDP guessing 8 fails @1.5s": (1, lambda r: steps(
        [(0, 0, U1, 10, KALI)] + [(u(r, 1, 2), 0, U1, 10, KALI) for _ in range(7)])),
    "M08 credential stuffing 20 fails/60s, 4 users": (1, lambda r: steps(
        [(0 if i == 0 else u(r, 2, 4), 0,
          ["datn_lab01", "datn_lab02", "datn_lab03", "alice"][i % 4], 3, KALI)
         for i in range(20)])),
    "M09 quick guess 1 fail + 1 success (08:41-like)": (1, lambda r: steps(
        [(0, 0, U1, 3, KALI), (u(r, .3, 1.5), 1, U1, 3, KALI)])),
    "M10 guessing 2 fails + success over 10s": (1, lambda r: steps(
        [(0, 0, U1, 3, KALI), (u(r, 3, 6), 0, U1, 3, KALI), (u(r, 3, 6), 1, U1, 3, KALI)])),
})


def account_rows(per_scenario, seed):
    order = PAYLOAD["families"]["account"]["feature_order"]
    base = datetime(2026, 12, 17, 1, 30, 5, tzinfo=UTC)
    rows = []
    for number, (name, (label, generate)) in enumerate(ACCOUNT.items()):
        for variant in range(per_scenario):
            rng = random.Random(f"{seed}-{name}-{variant}")
            start = base + timedelta(minutes=10 * (number * per_scenario + variant),
                                     seconds=rng.uniform(0, 30))
            alerts = [
                windows_logon(i, start + timedelta(seconds=offset), 4624 if ok else 4625,
                              user, logon_type, ip)
                for i, (offset, ok, user, logon_type, ip) in enumerate(generate(rng))
            ]
            batch = aggregate_wazuh_alerts(alerts, source_config=CFG, use_runtime_baseline=False)
            for item in batch.incidents:
                if item.incident.family_hint == "account":
                    rows.append(score("account", name, label, variant, item, order,
                                      {"source_history_known": 1.0, "new_source_for_user": 0.0}))
    return rows


# ------------------------------------------------------------------ c2 cases
PARENT = {"parentProcessGuid": "{SYN-PARENT}", "parentProcessId": "4242",
          "parentImage": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"}
CURL = r"C:\Windows\System32\curl.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
IMPLANT = r"C:\Users\Public\update-agent.exe"
UPDATER = r"C:\Program Files\Vendor\updater.exe"
BROWSER = r"C:\Program Files\Browser\browser.exe"


def sysmon(run, index, at, event_id, eventdata):
    return {"id": f"{run}-w{index}", "timestamp": at.isoformat(),
            "agent": {"id": "001", "name": "WIN11-TARGET"},
            "data": {"win": {"system": {
                "eventID": str(event_id), "eventRecordID": f"{run}-{index}",
                "systemTime": at.isoformat(), "providerName": "Microsoft-Windows-Sysmon",
                "channel": "Microsoft-Windows-Sysmon/Operational",
            }, "eventdata": {**eventdata, "utcTime": at.isoformat()}}}}


def eve(run, index, at, payload):
    return {"id": f"{run}-s{index}", "agent": {"id": "002", "name": "NET-SENSOR"},
            "timestamp": at.isoformat(),
            "full_log": json.dumps({"timestamp": at.isoformat(), **payload})}


def http_session(run, start, gaps, methods, sent, received, image, shared_process):
    events, at, w, s = [], start, 0, 0
    shared = f"{{SYN-{run}-P}}"
    if shared_process:
        events.append(sysmon(run, w, at - timedelta(seconds=1), 1,
                             {"image": image, "commandLine": f'"{image}"',
                              "processGuid": shared, **PARENT}))
        w += 1
    for n, (method, up, down) in enumerate(zip(methods, sent, received, strict=True)):
        guid = shared if shared_process else f"{{SYN-{run}-{n}}}"
        uri, port = f"/beacon?n={n + 1}", 50001 + n
        if not shared_process:
            events.append(sysmon(run, w, at - timedelta(milliseconds=100), 1, {
                "image": image, "commandLine": f"{image} http://10.40.0.10:8081{uri}",
                "processGuid": guid, **PARENT}))
            w += 1
        events.append(sysmon(run, w, at, 3, {
            "image": image, "processGuid": guid, "sourceIp": "10.20.0.10",
            "sourcePort": str(port), "protocol": "tcp", "destinationIp": "10.40.0.10",
            "destinationPort": "8081", "initiated": "true"}))
        w += 1
        common = {"src_ip": "10.20.0.10", "src_port": port, "proto": "TCP",
                  "dest_ip": "10.40.0.10", "dest_port": 8081, "flow_id": f"{run}-{n}"}
        events.append(eve(run, s, at, {**common, "event_type": "http", "http": {
            "url": uri, "http_method": method, "status": 200, "length": down}}))
        events.append(eve(run, s + 1, at + timedelta(seconds=60), {**common, "event_type": "flow",
            "flow": {"start": at.isoformat(), "end": (at + timedelta(milliseconds=10)).isoformat(),
                     "bytes_toserver": up + 300, "bytes_toclient": down + 200}}))
        s += 2
        if n < len(gaps):
            at += timedelta(seconds=gaps[n])
    return events


def jitter(rng, mean, spread, count):
    return [round(max(.2, mean * (1 + rng.uniform(-spread, spread))), 3) for _ in range(count)]


def plan(gaps, methods, received, image, *, sent=None, shared=True):
    return dict(gaps=gaps, methods=methods, sent=sent, received=received, image=image,
                shared_process=shared)


C2 = OrderedDict({
    "CB01 updater health poll GET 30s +-5%": (0, lambda r, n=None: (lambda n: plan(
        jitter(r, 30, .05, n - 1), ["GET"] * n, [r.randint(200, 400) for _ in range(n)],
        UPDATER))(r.randint(6, 9))),
    "CB02 browser irregular API, mixed methods": (0, lambda r: (lambda n: plan(
        [r.uniform(1, 40) for _ in range(n - 1)], [r.choice(["GET", "GET", "POST"])
                                                  for _ in range(n)],
        [r.randint(300, 20000) for _ in range(n)], BROWSER))(r.randint(5, 9))),
    "CB03 single large download (2 GET)": (0, lambda r: plan(
        [r.uniform(1, 5)], ["GET", "GET"], [r.randint(30000, 65000) for _ in range(2)], CURL,
        shared=False)),
    "CB04 telemetry POST every 60s +-10%": (0, lambda r: (lambda n: plan(
        jitter(r, 60, .1, n - 1), ["POST"] * n, [r.randint(100, 200) for _ in range(n)], UPDATER,
        sent=[r.randint(800, 1500) for _ in range(n)]))(r.randint(4, 5))),
    "CB05 REST poll GET 5s +-20%": (0, lambda r: (lambda n: plan(
        jitter(r, 5, .2, n - 1), ["GET"] * n, [r.randint(500, 900) for _ in range(n)],
        BROWSER))(r.randint(10, 16))),
    "CB06 training-like health poll GET/POST 10s": (0, lambda r: plan(
        jitter(r, 10, .03, 7), ["GET", "POST"] * 4, [256] * 8, CURL, sent=[0, 128] * 4,
        shared=False)),
    "CB07 API burst, 6 calls in 3s": (0, lambda r: plan(
        [r.uniform(.2, .8) for _ in range(5)], ["GET", "POST", "GET", "POST", "GET", "GET"],
        [r.randint(500, 3000) for _ in range(6)], BROWSER, sent=[0, 400, 0, 400, 0, 0])),
    "CM01 curl beacon 5s +-30% GET/POST (training-like)": (1, lambda r: plan(
        jitter(r, 5, .3, 7), ["GET", "POST"] * 4, [512] * 8, CURL,
        sent=[0, r.choice([512, 1024, 2048])] * 4, shared=False)),
    "CM02 implant 1 process, 10s +-30%, mostly GET": (1, lambda r: (lambda n: plan(
        jitter(r, 10, .3, n - 1), [("POST" if r.random() < .3 else "GET") for _ in range(n)],
        [r.randint(100, 600) for _ in range(n)], IMPLANT))(r.randint(8, 14))),
    "CM03 slow beacon 60s +-20%": (1, lambda r: plan(
        jitter(r, 60, .2, 3), ["GET", "POST"] * 2, [300] * 4, IMPLANT, sent=[0, 800] * 2)),
    "CM04 fast beacon 1s +-50%": (1, lambda r: (lambda n: plan(
        jitter(r, 1, .5, n - 1), ["GET", "POST"] * (n // 2), [200] * n, IMPLANT,
        sent=[0, 256] * (n // 2)))(2 * r.randint(10, 20))),
    "CM05 GET-only tasking beacon 8s +-25%": (1, lambda r: (lambda n: plan(
        jitter(r, 8, .25, n - 1), ["GET"] * n, [r.randint(64, 200) for _ in range(n)],
        IMPLANT))(r.randint(6, 12))),
    "CM06 staged exfil, large POST 3-12s": (1, lambda r: plan(
        [r.uniform(3, 12) for _ in range(3)], ["GET", "POST"] * 2,
        [r.choice([128, 8192]) for _ in range(4)], CURL, sent=[0, 16384] * 2, shared=False)),
    "CM07 powershell beacon 7s +-40%": (1, lambda r: plan(
        jitter(r, 7, .4, 7), ["GET", "POST"] * 4, [512] * 8, POWERSHELL,
        sent=[0, r.choice([512, 1024])] * 4)),
})


def c2_rows(per_scenario, seed):
    order = PAYLOAD["families"]["c2"]["feature_order"]
    base = datetime(2026, 12, 17, 4, 0, 10, tzinfo=UTC)
    rows = []
    for number, (name, (label, generate)) in enumerate(C2.items()):
        for variant in range(per_scenario):
            rng = random.Random(f"{seed}-{name}-{variant}")
            p = generate(rng)
            if p["sent"] is None:
                p["sent"] = [0 if m == "GET" else rng.randint(200, 4000) for m in p["methods"]]
            start = base + timedelta(minutes=10 * (number * per_scenario + variant),
                                     seconds=rng.uniform(0, 20))
            run = f"S{number}V{variant}"
            raw = http_session(run, start, p["gaps"], p["methods"], p["sent"], p["received"],
                               p["image"], p["shared_process"])
            alerts = [WazuhAlert.model_validate({"rule": {"id": "synthetic", "level": 3}, **e})
                      for e in raw]
            batch = aggregate_http_alerts(alerts, source_config=CFG, use_runtime_baseline=False)
            for item in batch.incidents:
                if item.incident.family_hint == "c2":
                    rows.append(score("c2", name, label, variant, item, order, {
                        "dominant_tcp_context_known": 1.0, "dominant_tcp_new_destination": 0.0}))
    return rows


# ------------------------------------------------------------------ scoring
def score(family, name, label, variant, item, order, enrolled_context):
    features = {key: item.incident.features.get(key) for key in order}
    as_live = predict(family, features)  # no enrolled baseline, as in the 16-17/12 lab runs
    enrolled = predict(family, {**features, **enrolled_context})
    return dict(
        family=family, scenario=name, label=label, variant=variant, features=features,
        quality=item.quality_status, evidence_quality=item.evidence_quality,
        probability=as_live["probability_malicious"], alert=as_live["development_prediction"],
        ood_as_live=as_live["ood"], ood_enrolled=enrolled["ood"],
        probability_enrolled=enrolled["probability_malicious"],
    )


def confusion(rows, predicate=lambda r: r["alert"] == 1):
    tp = sum(r["label"] == 1 and predicate(r) for r in rows)
    fp = sum(r["label"] == 0 and predicate(r) for r in rows)
    fn = sum(r["label"] == 1 and not predicate(r) for r in rows)
    tn = sum(r["label"] == 0 and not predicate(r) for r in rows)

    def ratio(a, b):
        return round(a / b, 3) if b else None

    return dict(n=len(rows), tp=tp, fp=fp, fn=fn, tn=tn, precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), false_positive_rate=ratio(fp, fp + tn))


def report(rows):
    out = {}
    for family in ("account", "c2"):
        part = [r for r in rows if r["family"] == family]
        in_domain = [r for r in part if not r["ood_enrolled"]]
        flagged = [r for r in part if r["ood_enrolled"]]
        false_alerts = [r for r in part if r["label"] == 0 and r["alert"] == 1]
        scenarios = OrderedDict()
        for r in part:
            scenarios.setdefault(r["scenario"], []).append(r)
        out[family] = dict(
            model_only=confusion(part),
            in_development_support=confusion(in_domain),
            outside_development_support=confusion(flagged),
            false_alerts=len(false_alerts),
            false_alerts_flagged_ood=sum(bool(r["ood_enrolled"]) for r in false_alerts),
            ood_rate_as_live=round(sum(bool(r["ood_as_live"]) for r in part) / len(part), 3),
            ood_rate_enrolled=round(len(flagged) / len(part), 3),
            scenarios=[dict(
                scenario=name, label=items[0]["label"], n=len(items),
                alert_rate=round(sum(r["alert"] for r in items) / len(items), 3),
                median_probability=round(
                    sorted(r["probability"] for r in items)[len(items) // 2], 4),
                ood_rate_enrolled=round(
                    sum(bool(r["ood_enrolled"]) for r in items) / len(items), 3),
                ood_features=dict(
                    Counter(f for r in items for f in r["ood_enrolled"]).most_common(3)),
            ) for name, items in scenarios.items()],
        )
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--per-scenario", type=int, default=15)
    parser.add_argument("--seed", default="20261217")
    args = parser.parse_args()
    rows = account_rows(args.per_scenario, args.seed) + c2_rows(args.per_scenario, args.seed)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "cases.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    summary = dict(
        scope="SYNTHETIC_INDEPENDENT_LABELLED_MEASUREMENT_ONLY",
        model_sha256=hashlib.sha256(ARCHIVE.read_bytes()).hexdigest(),
        model_version=PAYLOAD["metadata"]["model_version"],
        thresholds={f: PAYLOAD["families"][f]["development_threshold"] for f in ("account", "c2")},
        seed=args.seed, per_scenario=args.per_scenario, **report(rows),
    )
    (args.out / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps({k: summary[k] if k not in ("account", "c2") else {
        x: summary[k][x] for x in summary[k] if x != "scenarios"} for k in summary}, indent=1))


if __name__ == "__main__":
    main()

from __future__ import annotations

import csv
import importlib.util
import io
import json
import time
import types
from collections import Counter
from pathlib import Path

from .common import (
    MODEL_SHA,
    canonical,
    check_bucket,
    digest,
    file_hash,
    instant,
    save,
    save_text,
    utc,
    verify_engine,
)


def replay(case):
    import hashlib

    from api.app.contracts import WazuhAlert
    from ml.context import BaselineSnapshot, verify_baseline_capture
    from ml.http_pipeline import aggregate_http_alerts
    from ml.telemetry import event_time

    native = {}
    for row in case["raw"]:
        raw = json.loads(row["raw_json"])
        sha = hashlib.sha256(canonical(raw)).hexdigest()
        alias = (
            "archive-occurrence-v2-"
            + hashlib.sha256(row["occurrence"].encode()).hexdigest()[:24]
            + "-"
            + sha
        )
        if sha != row["digest"] or alias != row["alert_id"] or alias in native:
            raise ValueError("raw digest, occurrence identity or duplicate proof failed")
        native[alias] = raw
    alerts, context = [], []
    for rows, target in ((case["core"], alerts), (case["process_context"], context)):
        for row in rows:
            raw = native.get(row["alert_id"])
            if raw is None:
                raise ValueError("derived proof has no native raw occurrence")
            envelope = dict(raw, id=row["alert_id"])
            envelope.setdefault("rule", {"id": "archive-raw", "level": 0})
            alert = WazuhAlert.model_validate(envelope)
            if digest(alert.model_dump(mode="json")) != row["payload_hash"]:
                raise ValueError("core/native payload mismatch")
            if json.loads(row["payload_json"]) != alert.model_dump(mode="json"):
                raise ValueError("core JSON differs from normalized native payload")
            timestamp = event_time(alert.model_dump(mode="json"))
            if timestamp is None or abs(timestamp.timestamp() - row["event_timestamp"]) > 1e-6:
                raise ValueError("native event time differs from core timestamp")
            if (
                target is alerts
                and not case["bucket_start"] <= timestamp.timestamp() < case["bucket_start"] + 300
            ):
                raise ValueError("a core observation was reused outside its prospective bucket")
            target.append(alert)
    baseline = BaselineSnapshot.model_validate(case["baseline"])
    verify_baseline_capture(baseline, case["baseline_capture_utf8"].encode())
    record = case["record"]
    if record is None:
        return None
    if (
        not case["bucket_start"]
        <= instant(record["incident"]["start_time"])
        < case["bucket_start"] + 300
    ):
        raise ValueError("incident is not in the registered native bucket")
    batch = aggregate_http_alerts(
        alerts,
        window_minutes=5,
        process_context=context,
        baseline=baseline,
        use_runtime_baseline=False,
        source_config=case["source_config"],
    )
    found = [
        item
        for item in batch.incidents
        if item.incident.incident_id == record["incident"]["incident_id"]
    ]
    if len(found) != 1 or found[0].ordered_vector != record["ordered_vector"]:
        raise ValueError("full-window vector parity failed")
    actual, stored = found[0].incident.model_dump(mode="json"), record["incident"]
    for key in actual:
        if key in {"review_reasons", "observation_quality"}:
            continue
        if actual[key] != stored.get(key):
            raise ValueError("full-window incident parity failed: " + key)
    if not set(actual["review_reasons"]) <= set(stored["review_reasons"]):
        raise ValueError("native review reasons were removed")
    if actual["observation_quality"] != "COMPLETE" and stored["observation_quality"] == "COMPLETE":
        raise ValueError("a partial observation was promoted to COMPLETE")
    return record


class Predictor:
    def __init__(self, engine):
        import tarfile

        from lab_runtime.service import support_violations

        verify_engine(engine)
        spec = importlib.util.spec_from_file_location(
            "eval_saved_model", Path(engine) / "docs/development-runtime/predict.py"
        )
        self.saved = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.saved)
        archive = Path(engine) / "docs/lab-response/assets/model.tar.gz"
        self.payload, self.schema = self.saved.load_archive(archive, MODEL_SHA)
        with tarfile.open(archive, "r:gz") as stream:
            self.eda = json.load(stream.extractfile("development-model/eda_train.json"))
        self.support = support_violations

    def __call__(self, row):
        # Deliberately accepts only native family/features, never labels, slot or profile.
        if set(row) != {"family", "features"}:
            raise ValueError("unexpected inference fields")
        result = self.saved.predict_records(self.payload, self.schema, [row])[0]
        result["out_of_distribution_features"] = self.support(
            row,
            self.eda,
            self.payload["families"][row["family"]]["feature_order"],
        )
        return result


def proposed(record, native_context, protocol, predictor, as_of):
    """Counterfactual policy evaluation, no Control constructor/DB/job/network method."""
    from lab_runtime.service import Control

    instance = object.__new__(Control)
    instance.config = {
        "probability_floor": protocol["probability_floor"],
        "risk_floor": protocol["risk_floor"],
    }
    instance.policies = {protocol["endpoint_id"]: protocol["policy"]}
    instance.asset_to_endpoint = {
        name.casefold(): endpoint
        for endpoint, names in protocol["asset_bindings"].items()
        for name in names
    }
    instance.endpoint_ready = lambda endpoint: (
        endpoint == protocol["endpoint_id"] and native_context["endpoint_ready"]
    )
    instance.predictor = predictor
    namespace = dict(Control._evaluate.__globals__, time=types.SimpleNamespace(time=lambda: as_of))
    function = types.FunctionType(Control._evaluate.__code__, namespace)
    decision = function(instance, record)
    # The live dispatcher adds scope checks after _evaluate. Preserve those limits
    # in the offline proposal; SHADOW itself never grants an execution permission.
    target, policy = decision["target"], protocol["policy"]
    if decision["family"] == "c2":
        protected = set(policy["protected_ips"]) | {m["address"] for m in policy["management"]}
        if target not in policy["allowed_ips"] or target in protected:
            decision["reasons"].append("target_outside_enrollment")
        if "block_ip" not in policy["enabled_actions"]:
            decision["reasons"].append("action_not_enabled")
        if not record.get("transport_proof", {}).get("eof"):
            decision["reasons"].append("native_transport_unproven")
    decision["reasons"] = sorted(set(decision["reasons"]))
    decision["policy_candidate_if_armed"] = not decision["reasons"]
    decision["disposition"] = "ASSISTED" if decision["reasons"] else "LAB_AUTO_CANDIDATE"
    decision["actual_action_executed"] = False
    return decision


def assess(case, slot, protocol, predictor):
    base = {
        "slot": slot["slot"],
        "family": slot["family"],
        "label": slot["label"],
        "profile": slot["profile"]["name"],
        "actor_completed": case["actor"].get("completed", False),
        "source_case_sha256": digest(case),
        "actual_action_executed": False,
    }
    if case.get("terminal_actor_failure") or case.get("terminal_capture_failure"):
        return {
            **base,
            "available": False,
            "reason": "CAPTURE_FAILED" if case.get("terminal_capture_failure") else "ACTOR_FAILED",
            "systems": {},
        }
    record = replay(case)
    if record is None or record["incident"]["family_hint"] != slot["family"]:
        return {
            **base,
            "available": False,
            "reason": "NO_ATTRIBUTED_NATIVE_INCIDENT",
            "systems": {},
        }
    row = record["incident"]
    model_input = {"family": row["family_hint"], "features": row["features"]}
    started = time.perf_counter_ns()
    inference = predictor(model_input)
    latency = (time.perf_counter_ns() - started) / 1e6
    started = time.perf_counter_ns()
    decision = proposed(record, case["native_context"], protocol, predictor, case["captured_at"])
    policy_latency = (time.perf_counter_ns() - started) / 1e6
    ai = inference["development_prediction"]
    severity = row["base_severity"]
    if type(severity) not in (int, float) or not 0 <= severity <= 15:
        raise ValueError("invalid native severity")
    rule = int(severity >= protocol["rule_severity_threshold"])
    c2 = row["family_hint"] == "c2"
    return {
        **base,
        "available": True,
        "incident_id": row["incident_id"],
        "quality": record["quality_status"],
        "context": row["context_status"],
        "out_of_distribution_features": inference["out_of_distribution_features"],
        "systems": {
            "A": {"prediction": rule, "score": severity / 15, "candidate": c2 and bool(rule)},
            "B": {
                "prediction": ai,
                "score": inference["probability_malicious"],
                "candidate": c2 and bool(ai),
                "offline_inference_ms": latency,
            },
            "C": {
                "prediction": ai,
                "score": inference["probability_malicious"],
                "candidate": c2 and decision["policy_candidate_if_armed"],
                "decision": decision,
                "offline_model_and_policy_ms": policy_latency,
            },
        },
    }


def metrics(rows, system):
    from sklearn.metrics import average_precision_score, confusion_matrix

    observed = [row for row in rows if row["available"]]
    empty = {
        "c2_candidate_count": 0,
        "c2_false_candidate_count": 0,
        "false_candidate_fraction": None,
        "actual_farr": None,
        "actual_containment_rate": None,
        "confidence_intervals": None,
    }
    if not observed:
        return {
            **empty,
            "n_registered": len(rows),
            "n_scored": 0,
            "coverage": 0,
            "precision": None,
            "recall": None,
            "f1": None,
            "fpr": None,
            "pr_auc": None,
        }
    labels = [row["label"] for row in observed]
    predictions = [row["systems"][system]["prediction"] for row in observed]
    scores = [row["systems"][system]["score"] for row in observed]
    tn, fp, fn, tp = [
        int(value) for value in confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
    ]
    candidates = [row for row in observed if row["systems"][system]["candidate"]]
    false_candidates = sum(row["label"] == 0 for row in candidates)
    return {
        "n_registered": len(rows),
        "n_scored": len(observed),
        "coverage": len(observed) / len(rows),
        "confusion_matrix_tn_fp_fn_tp": [tn, fp, fn, tp],
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
        "pr_auc": float(average_precision_score(labels, scores)) if set(labels) == {0, 1} else None,
        "registered_malicious_detection_yield": tp / sum(r["label"] == 1 for r in rows)
        if any(r["label"] == 1 for r in rows)
        else None,
        "c2_candidate_count": len(candidates),
        "c2_false_candidate_count": false_candidates,
        "false_candidate_fraction": false_candidates / len(candidates) if candidates else None,
        "actual_farr": None,
        "actual_containment_rate": None,
        "confidence_intervals": None,
    }


def export_tables(workspace, role, report):
    """Tables are derived views; the sealed JSON remains the primary result."""
    paths = []
    columns = (
        "family",
        "system",
        "n_registered",
        "n_scored",
        "coverage",
        "precision",
        "recall",
        "f1",
        "fpr",
        "pr_auc",
        "confusion_matrix_tn_fp_fn_tp",
        "c2_candidate_count",
        "c2_false_candidate_count",
        "false_candidate_fraction",
        "actual_farr",
    )
    table = io.StringIO(newline="")
    writer = csv.writer(table)
    writer.writerow(columns)
    for family, systems in report["families"].items():
        for system, result in systems.items():
            row = dict(result, family=family, system=system)
            writer.writerow(
                [
                    json.dumps(row[k]) if isinstance(row.get(k), list) else row.get(k)
                    for k in columns
                ]
            )
    destination = Path(workspace) / "results" / (role + "-metrics.csv")
    save_text(destination, table.getvalue())
    paths.append(destination)
    table = io.StringIO(newline="")
    writer = csv.writer(table)
    writer.writerow(
        (
            "slot",
            "family",
            "label",
            "available",
            "quality_or_failure",
            "A_prediction",
            "B_prediction",
            "C_prediction",
            "C_candidate_if_armed",
            "C_reasons",
            "actual_action_executed",
        )
    )
    for row in report["records"]:
        systems = row["systems"]
        writer.writerow(
            (
                row["slot"],
                row["family"],
                row["label"],
                row["available"],
                row.get("quality", row.get("reason")),
                *[systems.get(k, {}).get("prediction") for k in ("A", "B", "C")],
                systems.get("C", {}).get("candidate"),
                ";".join(systems.get("C", {}).get("decision", {}).get("reasons", [])),
                False,
            )
        )
    destination = Path(workspace) / "results" / (role + "-cases.csv")
    save_text(destination, table.getvalue())
    paths.append(destination)
    return [{"path": str(p.relative_to(workspace)), "sha256": file_hash(p)} for p in paths]


def evaluate(workspace, protocol, role, commitments, engine, *, frozen_at=None):
    predictor = Predictor(engine)
    results = []
    buckets = set()
    for slot in [row for row in protocol["rows"] if row["role"] == role]:
        receipt = commitments[slot["slot"]]
        path = Path(workspace) / receipt["path"]
        if (
            not path.resolve().is_relative_to(Path(workspace).resolve())
            or file_hash(path) != receipt["sha256"]
        ):
            raise ValueError("case integrity failed after reservation; preserve opening")
        case = json.loads(path.read_bytes())
        if case["slot"] != slot["slot"] or case["opaque_id"] != slot["opaque_id"]:
            raise ValueError("case identity differs from registered slot")
        if not case.get("terminal_actor_failure"):
            check_bucket(protocol, role, case["bucket_start"], frozen_at=frozen_at)
            if case["bucket_start"] in buckets:
                raise ValueError("two evaluation slots reused one native observation bucket")
            buckets.add(case["bucket_start"])
        results.append(assess(case, slot, protocol, predictor))
    report = {
        "version": "abc-prospective-assessment-v1",
        "role": role,
        "collection_design": "SINGLE_SESSION_SEQUENTIAL_HOLDOUT"
        if "session_end" in protocol
        else "DISTINCT_UTC_DAYS",
        "observation_bucket_dates_utc": sorted({utc(bucket)[:10] for bucket in buckets}),
        "session_deadline_utc": protocol.get("session_end"),
        "validation_frozen_at": frozen_at,
        "protocol_sha256": digest(protocol),
        "model_sha256": MODEL_SHA,
        "threshold_policy": protocol["threshold_policy"],
        "ti": "UNKNOWN",
        "families": {
            family: {
                name: metrics([row for row in results if row["family"] == family], name)
                for name in ("A", "B", "C")
            }
            for family in ("account", "c2")
        },
        "records": results,
        "quality_counts": dict(Counter(row.get("quality", "UNAVAILABLE") for row in results)),
        "assessment_status": "ALL_REGISTERED_CASES_SCORABLE"
        if all(r["available"] for r in results)
        else "INCOMPLETE_COVERAGE_REQUIRES_DISCLOSURE",
        "actual_actions_executed": 0,
        "actual_farr": None,
        "response_latency_T0_T4": None,
        "interpretation": (
            "Offline proposals only. B/C share the frozen detector; "
            "C changes response eligibility. Account never contributes AUTO counts. "
            "Missing observations remain in coverage denominators."
        ),
        "deployment_eligible": False,
        "automation_eligible": False,
        "uncertainty": protocol["uncertainty"],
        "scope": "CONTROLLED_SMALL_LAB_NOT_UNSEEN_ENVIRONMENT",
    }
    destination = Path(workspace) / "results" / (role + ".json")
    save(destination, report)
    artifacts = export_tables(workspace, role, report)
    return {
        "path": str(destination.relative_to(workspace)),
        "sha256": file_hash(destination),
        "artifacts": artifacts,
    }

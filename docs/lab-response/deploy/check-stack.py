"""Isolated Docker component check. Fake endpoint receipts NEVER prove OS containment.

Run after building the image. Does not access the existing API/n8n, host firewall,
accounts, or VM. Temporary credentials and containers are deleted after the check.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def docker(*args, timeout=180):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        # Diagnostic output may contain imported credentials; keep it out of reports.
        raise RuntimeError(f"Docker command failed: {args[0]} (exit {result.returncode})")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="datn-lab-response:20261128")
    parser.add_argument("--n8n-image", default="docker.n8n.io/n8nio/n8n:2.44.6")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists():
        raise FileExistsError("Preserve previous report")
    spec = importlib.util.spec_from_file_location(
        "lab_bootstrap", Path(__file__).with_name("bootstrap.py")
    )
    bootstrap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bootstrap)
    sys.path.insert(0, str(ROOT / "docs/lab-response"))
    from lab_runtime.wire import sign_envelope

    scope = "datn-check-" + secrets.token_hex(5)
    network, server, runner = scope, scope + "-service", scope + "-n8n"
    report = dict(
        scope="ISOLATED_DOCKER_COMPONENT_TEST",
        real_response_proven=False,
        native_endpoint_used=False,
        checks=[],
    )
    with tempfile.TemporaryDirectory(prefix="datn-lab-check-") as folder:
        temp = Path(folder)
        enrollment = json.loads(Path(__file__).with_name("enrollment.example.json").read_text())
        bundle = temp / "private"
        bootstrap.create_bundle(enrollment, bundle, ROOT, certificates=False)
        config = json.loads((bundle / "service.json").read_text())
        credentials = config["credentials"]
        # Only this temporary component server uses a localhost certificate.
        prepare = temp / "cert.py"
        prepare.write_text(
            """import subprocess
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
 '-keyout','/private/server.key','-out','/private/server.crt','-subj','/CN=localhost',
 '-addext','subjectAltName=IP:127.0.0.1,DNS:lab-autoresponse'],check=True,
 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
""",
            encoding="utf-8",
        )
        docker(
            "run",
            "--rm",
            "--user",
            "65532:65532",
            "--entrypoint",
            "python",
            "--mount",
            f"type=bind,source={bundle},target=/private",
            "--mount",
            f"type=bind,source={prepare},target=/cert.py,readonly",
            args.image,
            "/cert.py",
        )
        (bundle / "service.json").write_text(json.dumps(config), encoding="utf-8")
        for path in bundle.rglob("*"):
            if path.is_file():
                path.chmod(0o644)
        (bundle / "state").chmod(0o777)  # Ephemeral test volume; production bootstrap uses0700.
        try:
            docker("network", "create", network)
            docker(
                "run",
                "--detach",
                "--name",
                server,
                "--network",
                network,
                "--network-alias",
                "lab-autoresponse",
                "--publish",
                "127.0.0.1::8443",
                "--read-only",
                "--tmpfs",
                "/sqlite-tmp:rw,nosuid,noexec,mode=0700,uid=65532,gid=65532",
                "--env",
                "SQLITE_TMPDIR=/sqlite-tmp",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--pids-limit",
                "128",
                "--memory",
                "1g",
                "--cpus",
                "2",
                "--mount",
                f"type=bind,source={bundle},target=/private,readonly",
                "--mount",
                f"type=bind,source={bundle / 'state'},target=/state",
                "--env",
                "LAB_CONFIG=/private/service.json",
                args.image,
            )
            port = docker("port", server, "8443/tcp").strip().rsplit(":", 1)[1]
            origin = f"https://127.0.0.1:{port}"
            context = ssl.create_default_context(cafile=bundle / "server.crt")

            def call(route, role="operator", body=None):
                key = (
                    credentials["executors"]["lab-win11"]
                    if role == "executor"
                    else credentials[role]
                )
                request = urllib.request.Request(
                    origin + route,
                    data=None if body is None else json.dumps(body).encode(),
                    headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(request, context=context, timeout=10) as response:
                    return json.load(response)

            deadline = time.monotonic() + 60
            while True:
                try:
                    ready = call("/v1/ready")
                    break
                except OSError:
                    if (
                        docker("inspect", "--format", "{{.State.Running}}", server).strip()
                        != "true"
                    ):
                        raise RuntimeError("Component service exited during startup") from None
                    if time.monotonic() > deadline:
                        raise RuntimeError("TLS service did not become ready") from None
                    time.sleep(1)
            if ready["model"]["model_version"] != "development-20261127T154124Z":
                raise ValueError("Wrong saved model in live service")
            report["checks"].append("real_saved_model_loaded_over_verified_TLS")
            print("PASS: real model loaded; TLS verified", flush=True)
            policy = config["endpoints"][0]
            poll = dict(
                endpoint_id="lab-win11",
                hostname=policy["policy"]["hostname"],
                policy_sha256=policy["policy_sha256"],
                canary_passed=True,
                canary=dict(
                    principal_sid="S-1-5-18",
                    policy_sha256=policy["policy_sha256"],
                    observed_at=int(time.time()),
                ),
            )
            # Deliberate fake endpoint is ONLY a protocol check, never a native canary claim.
            call("/v1/executor/poll", "executor", poll)
            job = call(
                "/v1/operator/jobs",
                body=dict(
                    endpoint_id="lab-win11",
                    action="block_ip",
                    target=enrollment["allowed_ips"][0],
                    purpose="FUNCTIONAL_TEST",
                ),
            )
            issued = call("/v1/executor/poll", "executor", poll)["jobs"]
            if len(issued) != 1 or issued[0]["operation_id"] != job["operation_id"]:
                raise ValueError("Job protocol mismatch")
            call(
                "/v1/executor/receipts",
                "executor",
                dict(
                    endpoint_id="lab-win11",
                    operation_id=job["operation_id"],
                    status="NO_MUTATION",
                    detail="ISOLATED COMPONENT TEST - no OS mutation",
                    observed_at=int(time.time()),
                ),
            )
            stream = str(uuid.uuid4())
            mark = dict(
                stream_id=stream,
                started_at=time.time(),
                observed_at=time.time(),
                offset=0,
                eof=True,
                healthy=True,
            )
            call("/v1/transport", "ingest", sign_envelope(mark, credentials["ingest"]))
            # Synthetic native-shaped records deliberately arrive after the close.
            # They MUST stay PARTIAL/SHADOW. This tests actual pipeline -> saved
            # estimator through n8n without a feature upload or an action bypass.
            native = []
            for index, event_id in enumerate(("4625", "4624")):
                timestamp = datetime.fromtimestamp(time.time() - 400 + index, UTC).isoformat()
                native.append(
                    dict(
                        offset=index * 1000,
                        raw=dict(
                            id="collision",
                            timestamp=timestamp,
                            rule=dict(id="67023", level=7),
                            agent=dict(id="001", name="WIN11-TARGET"),
                            location="Security",
                            data=dict(
                                win=dict(
                                    system=dict(
                                        eventID=event_id,
                                        systemTime=timestamp,
                                        providerName="Microsoft-Windows-Security-Auditing",
                                        channel="Security",
                                    ),
                                    eventdata=dict(
                                        targetUserName="datn_lab01",
                                        targetUserSid=enrollment["allowed_account_sids"][0],
                                        ipAddress=enrollment["allowed_ips"][0],
                                        logonType="3",
                                    ),
                                )
                            ),
                        ),
                    )
                )
            acknowledged = call(
                "/v1/ingest",
                "ingest",
                sign_envelope(dict(stream_id=stream, records=native), credentials["ingest"]),
            )
            if acknowledged["accepted"] != 2:
                raise ValueError("Signed synthetic evidence did not reach the native adapter")
            report["checks"].append("scoped_poll_job_receipt_and_signed_transport_protocol")
            print("PASS: isolated control protocol", flush=True)
            # Offline TRAIN-derived smoke inputs exercise saved wrappers, NEVER action ingress.
            smoke = json.loads(
                docker(
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--entrypoint",
                    "python",
                    args.image,
                    "/app/docs/development-runtime/predict.py",
                    "--archive",
                    "/app/docs/lab-response/assets/model.tar.gz",
                    "--sha256",
                    bootstrap.MODEL_SHA,
                    "--records",
                    "/app/docs/lab-response/assets/smoke.jsonl",
                )
            )
            if smoke["record_count"] != 4 or smoke["automation_eligible"] is not False:
                raise ValueError("Model smoke mismatch")
            report["checks"].append("four_real_model_predictions_preserve_calibration_and_flags")
            print("PASS: real saved-model smoke", flush=True)
            # Separate n8n DB and container; existing repo-n8n-1 is never touched.
            n8n_dir = temp / "n8n"
            n8n_dir.mkdir()
            n8n_dir.chmod(0o777)
            workflow = json.loads((ROOT / "docs/lab-response/n8n/lab-response.json").read_text())
            workflow["id"] = "datnComponentCheck"
            for node in workflow["nodes"]:
                if node["type"].endswith("httpRequest"):
                    node["credentials"] = {
                        "httpHeaderAuth": {"id": "labCredential", "name": "Lab test"}
                    }
            (n8n_dir / "workflow.json").write_text(json.dumps(workflow))
            (n8n_dir / "credential.json").write_text(
                json.dumps(
                    [
                        dict(
                            id="labCredential",
                            name="Lab test",
                            type="httpHeaderAuth",
                            data=dict(
                                name="Authorization", value="Bearer " + credentials["workflow"]
                            ),
                        )
                    ]
                )
            )
            docker(
                "run",
                "--detach",
                "--name",
                runner,
                "--network",
                network,
                "--mount",
                f"type=bind,source={n8n_dir},target=/home/node/.n8n",
                "--entrypoint",
                "sleep",
                args.n8n_image,
                "600",
            )
            docker(
                "exec",
                runner,
                "n8n",
                "import:credentials",
                "--input=/home/node/.n8n/credential.json",
            )
            docker(
                "exec", runner, "n8n", "import:workflow", "--input=/home/node/.n8n/workflow.json"
            )
            result = docker("exec", runner, "n8n", "execute", "--id=datnComponentCheck")
            if "jobs_created" not in result or "SHADOW" not in result:
                raise ValueError("n8n did not execute the authenticated control route")
            state = call("/v1/operator/state")
            decisions = state["decisions"]
            if (
                not decisions
                or decisions[0]["probability_malicious"] is None
                or any(item["disposition"] != "ASSISTED" for item in decisions)
                or any(item["authority"] == "AI_AUTO_LAB" for item in state["jobs"])
            ):
                raise ValueError("Synthetic partial evidence must infer and remain assisted")
            report["checks"].append("actual_n8n_2_44_6_import_and_authenticated_workflow_execution")
            report["checks"].append("signed_synthetic_raw_pipeline_real_prediction_stays_assisted")
            account = next(item for item in decisions if item["family"] == "account")
            request_body = {"incident_id": account["incident_id"]}
            review = call("/v1/operator/review-account", body=request_body)
            if "incomplete_evidence" not in review["approval_blockers"]:
                raise ValueError("Partial evidence must be blocked at Account review")
            approval = dict(
                **request_body, target=enrollment["allowed_account_sids"][0],
                evidence_sha256=review["evidence_sha256"], accept_single_source_risk=True,
            )
            for route, role, body, expected in (
                ("review-account", "workflow", request_body, 403),
                ("approve-account", "executor", approval, 403),
                ("approve-account", "operator", approval, 400),
            ):
                try:
                    call(f"/v1/operator/{route}", role, body)
                except urllib.error.HTTPError as exc:
                    if exc.code != expected:
                        raise
                else:
                    raise ValueError(f"Unexpected acceptance of {route} by {role}")
            if call("/v1/operator/state")["jobs"] != state["jobs"]:
                raise ValueError("Rejected approvals must leave the job ledger unchanged")
            report["checks"].append("account_operator_TLS_routes_enforce_role_and_native_evidence")
            report["status"] = "PASS_COMPONENTS_ONLY"
        except BaseException:
            diagnostic = subprocess.run(
                ["docker", "logs", "--tail", "30", server],
                capture_output=True,
                text=True,
                timeout=15,
            )
            redacted = diagnostic.stdout + diagnostic.stderr
            for key in [
                *credentials["executors"].values(),
                *[credentials[role] for role in ("operator", "workflow", "ingest")],
            ]:
                redacted = redacted.replace(key, "[REDACTED]")
            print(redacted[-4000:], file=sys.stderr, flush=True)
            raise
        finally:
            for name in (runner, server):
                subprocess.run(["docker", "rm", "--force", name], capture_output=True, timeout=30)
            subprocess.run(["docker", "network", "rm", network], capture_output=True, timeout=30)
        with args.report.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

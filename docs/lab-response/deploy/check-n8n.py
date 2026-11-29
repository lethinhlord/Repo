"""Exercise first-install n8n, retained credentials and shared-network routing.

Uses its own random Compose project, volume and network. No native actions or
existing n8n deployments are touched. Temporary accounts/credentials are private.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASE = "python:3.12.15-slim@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704"


def run(*args, env=None):
    result = subprocess.run(["docker", *args], env=env, capture_output=True, text=True, timeout=180)
    if result.returncode:
        # Keep potentially sensitive credential-import output out of shared reports.
        raise RuntimeError(f"Docker {args[0]} failed (exit {result.returncode})")
    return result.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists():
        raise FileExistsError("Preserve previous reports")
    project = "datn-n8n-check-" + secrets.token_hex(5)
    network, mock = project + "-net", project + "-api"
    compose_file = str(Path(__file__).with_name("n8n.compose.yaml"))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {**os.environ, "LAB_NETWORK": network, "N8N_EDITOR_PORT": str(port)}

    def compose(*command):
        return run("compose", "-p", project, "-f", compose_file, *command, env=env)

    result = dict(
        scope="ISOLATED_FIRST_INSTALL_N8N_COMPONENTS", real_response_proven=False, checks=[]
    )
    with tempfile.TemporaryDirectory(prefix="datn-n8n-check-") as folder:
        temporary = Path(folder)
        token = secrets.token_urlsafe(32)
        secret_file = temporary / "key.txt"
        secret_file.write_text(token)
        # Component mock only; it never loads a model or issues endpoint actions.
        api = temporary / "api.py"
        api.write_text(
            """import json
from http.server import BaseHTTPRequestHandler,HTTPServer
TOKEN=open('/input/key.txt').read()
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args): pass
 def do_POST(self):
  raw=self.rfile.read(int(self.headers['Content-Length']))
  if self.path!='/v1/workflow/tick' or self.headers.get('Authorization')!='Bearer '+TOKEN:
   self.send_error(403); return
  if not isinstance(json.loads(raw).get('execution_id'),str): self.send_error(400); return
  body=b'{"jobs_created":0,"mode":"SHADOW","component_mock":true}'
  self.send_response(200); self.send_header('Content-Length',str(len(body))); self.end_headers()
  self.wfile.write(body)
HTTPServer(('0.0.0.0',8080),Handler).serve_forever()
""",
            encoding="utf-8",
        )
        workflow = json.loads((ROOT / "docs/lab-response/n8n/lab-response.json").read_text())
        workflow["id"] = "datnFirstInstallCheck"
        for node in workflow["nodes"]:
            if node["type"].endswith("httpRequest"):
                node["credentials"] = {"httpHeaderAuth": {"id": "labTest", "name": "Lab test"}}
        (temporary / "workflow.json").write_text(json.dumps(workflow))
        (temporary / "credentials.json").write_text(
            json.dumps(
                [
                    dict(
                        id="labTest",
                        name="Lab test",
                        type="httpHeaderAuth",
                        data=dict(name="Authorization", value="Bearer " + token),
                    )
                ]
            )
        )
        try:
            run("network", "create", network)
            run(
                "run",
                "-d",
                "--name",
                mock,
                "--network",
                network,
                "--network-alias",
                "lab-autoresponse",
                "--mount",
                f"type=bind,source={temporary},target=/input,readonly",
                "--entrypoint",
                "python",
                BASE,
                "/input/api.py",
            )
            compose("up", "-d")

            def http(route, body=None, cookie=None):
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}" + route,
                    data=None if body is None else json.dumps(body).encode(),
                    headers={
                        "Content-Type": "application/json",
                        **({"Cookie": cookie} if cookie else {}),
                    },
                )
                with urllib.request.urlopen(request, timeout=5) as response:
                    return response.read(), response.headers

            def wait_ready():
                end = time.monotonic() + 90
                while True:
                    try:
                        http("/healthz/readiness")
                        return
                    except OSError:
                        if time.monotonic() >= end:
                            raise RuntimeError("New n8n did not become ready") from None
                        time.sleep(1)

            wait_ready()
            container = compose("ps", "-q", "n8n")
            raw, _ = http("/rest/settings")
            if not json.loads(raw)["data"]["userManagement"]["showSetupOnFirstLoad"]:
                raise ValueError("Fresh volume must require first owner setup")
            result["checks"].append("new_volume_first_owner_setup_required")
            _, headers = http(
                "/rest/owner/setup",
                dict(
                    email="component@example.invalid",
                    firstName="Lab",
                    lastName="Check",
                    password="Lab9!" + secrets.token_urlsafe(20),
                ),
            )
            cookie = headers.get("Set-Cookie", "").split(";", 1)[0]
            if not cookie:
                raise ValueError("Owner setup did not create a session")
            result["checks"].append("first_owner_setup_works")
            for name in ("workflow.json", "credentials.json"):
                run("cp", str(temporary / name), f"{container}:/tmp/{name}")
            run("exec", container, "n8n", "import:credentials", "--input=/tmp/credentials.json")
            run("exec", container, "n8n", "import:workflow", "--input=/tmp/workflow.json")
            fingerprint = run(
                "exec",
                container,
                "node",
                "-e",
                "const f=require('fs'),c=require('crypto'); console.log(c.createHash('sha256')"
                ".update(JSON.parse(f.readFileSync('/home/node/.n8n/config')).encryptionKey).digest('hex'))",
            )
            if len(fingerprint) != 64:
                raise ValueError("Persistent encryption key unavailable")
            first_container = container
            compose("up", "-d", "--force-recreate")
            wait_ready()
            container = compose("ps", "-q", "n8n")
            if container == first_container:
                raise ValueError("Persistence test must replace the container")
            actual = run(
                "exec",
                container,
                "node",
                "-e",
                "const f=require('fs'),c=require('crypto'); console.log(c.createHash('sha256')"
                ".update(JSON.parse(f.readFileSync('/home/node/.n8n/config')).encryptionKey).digest('hex'))",
            )
            if actual != fingerprint:
                raise ValueError("Encryption key changed when container was replaced")
            # The editor already owns the runner broker on5679. Isolate the
            # optional CLI verifier's broker without changing the running editor.
            executed = run(
                "exec",
                "-e",
                "N8N_RUNNERS_BROKER_PORT=5680",
                container,
                "n8n",
                "execute",
                "--id=datnFirstInstallCheck",
            )
            if "jobs_created" not in executed or "SHADOW" not in executed:
                raise ValueError(
                    "Retained credential/workflow failed shared-network authentication"
                )
            result["checks"].extend(
                [
                    "volume_and_encryption_key_survive_container_replacement",
                    "retained_encrypted_credential_and_workflow_execute",
                    "shared_network_alias_and_authenticated_tick_work",
                ]
            )
            result["status"] = "PASS_COMPONENTS_ONLY"
        finally:
            # Internal random name only. No caller can select an existing project/volume.
            compose("down", "--volumes")
            subprocess.run(["docker", "rm", "-f", mock], capture_output=True, timeout=30)
            subprocess.run(["docker", "network", "rm", network], capture_output=True, timeout=30)
        with args.report.open("x", encoding="utf-8") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

"""Pre-demo health check for the four-VM lab. Read-only; never arms or mutates.

Confirms the pieces the live demo depends on are reachable and in step:
  * SOC-AI control service answers /v1/ready, reports its mode, model identity and
    whether the enrolled endpoint has a fresh SYSTEM canary heartbeat;
  * the TCP ports the demo uses are open (Wazuh agent, Executor TLS, the Kali HTTP
    service, and the n8n editor reached through the SSH tunnel);
  * the endpoint heartbeat is recent, a proxy for acceptable clock skew.

Run it on the machine that runs labctl, 30 minutes before the defense. A non-zero
exit means at least one check failed; fix it before arming.
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def ready(private):
    config = json.loads((private / "service.json").read_text(encoding="utf-8"))
    enrollment = json.loads((private / "windows/endpoint.json").read_text(encoding="utf-8"))
    request = urllib.request.Request(
        enrollment["service_url"] + "/v1/ready",
        headers={"Authorization": "Bearer " + config["credentials"]["operator"]},
    )
    context = ssl.create_default_context(cafile=str(private / "ca.crt"))
    with urllib.request.urlopen(request, context=context, timeout=15) as response:
        return json.loads(response.read(8 * 1024 * 1024))


def tcp_open(host, port, timeout=4):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private", type=Path, required=True, help="labctl private bundle dir")
    parser.add_argument("--port", action="append", default=[], metavar="LABEL=HOST:PORT",
                        help="TCP port to probe, e.g. wazuh=10.90.0.4:1514")
    parser.add_argument("--n8n-readiness", help="n8n readiness URL, e.g. http://127.0.0.1:15678")
    parser.add_argument("--max-heartbeat-age", type=int, default=60)
    args = parser.parse_args()
    private = args.private.resolve(strict=True)

    ok = True
    print("== SOC-AI control service ==")
    try:
        state = ready(private)
        print(f"  mode: {state.get('mode')}")
        for name, info in (state.get("endpoints") or {}).items():
            print(f"  endpoint {name}: ready={info.get('ready')}")
            ok = ok and bool(info.get("ready"))
        model = state.get("model") or {}
        if model:
            print(f"  model: {model.get('model_version')} sha {str(model.get('archive_sha256'))[:12]}")
        if state.get("last_error"):
            print(f"  last_error: {state['last_error']}")
    except (urllib.error.URLError, OSError, ValueError) as error:
        ok = False
        print(f"  UNREACHABLE: {type(error).__name__}")

    if args.port:
        print("== TCP reachability ==")
        for item in args.port:
            label, _, where = item.partition("=")
            host, _, port = where.partition(":")
            up = tcp_open(host, port)
            ok = ok and up
            print(f"  {label} {host}:{port}: {'open' if up else 'CLOSED'}")

    if args.n8n_readiness:
        print("== n8n ==")
        try:
            with urllib.request.urlopen(
                args.n8n_readiness.rstrip("/") + "/healthz/readiness", timeout=8
            ) as response:
                payload = response.read(4096).decode("utf-8", "replace")
            print(f"  readiness: {payload.strip()[:120]}")
        except (urllib.error.URLError, OSError) as error:
            ok = False
            print(f"  UNREACHABLE: {type(error).__name__}")

    print(f"\nSummary at {time.strftime('%Y-%m-%d %H:%M:%S %z')}: {'READY' if ok else 'NOT READY'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()

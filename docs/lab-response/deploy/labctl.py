"""Private lab operator client. Uses TLS verification; never prints credentials."""

from __future__ import annotations

import argparse
import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path


def request(root, route, body=None):
    config = json.loads((root / "service.json").read_text(encoding="utf-8"))
    # Bootstrap writes the certificate SAN for this exact private address.
    certificate = root / "ca.crt"
    enrollment = json.loads((root / "windows/endpoint.json").read_text(encoding="utf-8"))
    url = enrollment["service_url"] + route
    message = None if body is None else json.dumps(body, allow_nan=False).encode()
    outgoing = urllib.request.Request(
        url,
        data=message,
        headers={
            "Authorization": "Bearer " + config["credentials"]["operator"],
            "Content-Type": "application/json",
        },
    )
    context = ssl.create_default_context(cafile=certificate)
    with urllib.request.urlopen(outgoing, context=context, timeout=90) as response:
        raw = response.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("response exceeds evidence bound")
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("ready")
    commands.add_parser("arm")
    commands.add_parser("disarm")
    commands.add_parser("state")
    test = commands.add_parser("test")
    test.add_argument("--endpoint", required=True)
    test.add_argument(
        "--action", choices=["block_ip", "disable_account", "quarantine"], required=True
    )
    test.add_argument("--target", required=True)
    approve = commands.add_parser("approve-account")
    approve.add_argument("--incident", required=True)
    approve.add_argument("--sid", required=True)
    approve.add_argument("--evidence-sha256", required=True, help="Digest shown by review-account")
    approve.add_argument("--accept-single-source-risk", action="store_true",
                         help="Accept the displayed risk shortfall for native Windows Security")
    approve.add_argument("--accept-out-of-distribution-risk", action="store_true",
                         help="Accept that the model flagged this incident outside its training")
    review = commands.add_parser("review-account")
    review.add_argument("--incident", required=True)
    review_c2 = commands.add_parser("review-c2")
    review_c2.add_argument("--incident", required=True)
    approve_c2 = commands.add_parser("approve-c2")
    approve_c2.add_argument("--incident", required=True)
    approve_c2.add_argument("--ip", required=True, help="Proven destination shown by review-c2")
    approve_c2.add_argument("--evidence-sha256", required=True, help="Digest shown by review-c2")
    approve_c2.add_argument("--accept-out-of-distribution-risk", action="store_true",
                            help="Accept that the model flagged this incident outside its training")
    rollback = commands.add_parser("rollback")
    rollback.add_argument("--operation", required=True, help="operation_id to roll back now")
    export = commands.add_parser("export")
    export.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    route, body = "/v1/operator/state", None
    if args.command == "ready":
        route = "/v1/ready"
    elif args.command == "arm":
        route, body = "/v1/operator/arm", {"mode": "LAB_AUTHORIZED"}
    elif args.command == "disarm":
        route, body = "/v1/operator/disarm", {}
    elif args.command == "test":
        route, body = (
            "/v1/operator/jobs",
            dict(
                endpoint_id=args.endpoint,
                action=args.action,
                target=args.target,
                purpose="FUNCTIONAL_TEST",
            ),
        )
    elif args.command == "review-account":
        route, body = "/v1/operator/review-account", {"incident_id": args.incident}
    elif args.command == "approve-account":
        route, body = (
            "/v1/operator/approve-account",
            dict(incident_id=args.incident, target=args.sid, evidence_sha256=args.evidence_sha256,
                 accept_single_source_risk=args.accept_single_source_risk,
                 accept_out_of_distribution_risk=args.accept_out_of_distribution_risk),
        )
    elif args.command == "review-c2":
        route, body = "/v1/operator/review-c2", {"incident_id": args.incident}
    elif args.command == "approve-c2":
        route, body = (
            "/v1/operator/approve-c2",
            dict(incident_id=args.incident, target=args.ip, evidence_sha256=args.evidence_sha256,
                 accept_out_of_distribution_risk=args.accept_out_of_distribution_risk),
        )
    elif args.command == "rollback":
        route, body = "/v1/operator/rollback", {"operation_id": args.operation}
    try:
        result = request(args.private.resolve(strict=True), route, body)
        rendered = json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        if args.command == "export":
            # Exclusive creation keeps earlier evidence intact.
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(rendered)
            print("Saved private endpoint/decision/receipt evidence:", args.output)
        else:
            print(rendered, end="")
    except urllib.error.HTTPError as error:
        print("Service rejected request:", error.code, error.read(4096).decode("utf-8", "replace"))
        raise SystemExit(1) from None
    except (OSError, ValueError) as error:
        print("Request outcome may be UNKNOWN:", type(error).__name__)
        print(
            "Inspect state by operation ID before creating another test. Local TTL remains armed."
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()

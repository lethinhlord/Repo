"""Prepare a private, inert lab enrollment. Does not change any running service."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path

MODEL_SHA = "1831f7125e68944f8426467a29b9e4efec33f33eb7ae346318bb9467f966b0d0"
RFC1918 = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def policy_hash(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def private_ip(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in network for network in RFC1918) or int(address) & 255 in {0, 255}:
        raise ValueError("Use a unicast RFC1918 lab IPv4 address")
    return str(address)


def validate(value):
    """Validate identities before creating any private files or certificates."""
    required = {
        "soc_ip",
        "windows_ip",
        "wazuh_ip",
        "sensor_ip",
        "endpoint_id",
        "hostname",
        "windows_agent_name",
        "suricata_agent_name",
        "allowed_ips",
        "allowed_account_sids",
        "protected_account_sids",
        "ttl_seconds",
        "enabled_actions",
        "docker_network",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError("Enrollment fields differ from enrollment.example.json")
    addresses = {
        key: private_ip(value[key])
        for key in (
            "soc_ip",
            "windows_ip",
            "wazuh_ip",
            "sensor_ip",
        )
    }
    if len({addresses[key] for key in ("windows_ip", "wazuh_ip", "sensor_ip")}) != 3:
        raise ValueError("Windows, Wazuh and Suricata must identify distinct lab VMs")
    if addresses["soc_ip"] == addresses["windows_ip"]:
        raise ValueError("Linux controller cannot use the Windows endpoint address")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,14}", value["hostname"]):
        raise ValueError("Invalid Windows computer name")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{2,63}", value["endpoint_id"]):
        raise ValueError("Invalid endpoint ID")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value["docker_network"]):
        raise ValueError("Invalid Docker network name")
    for key in ("windows_agent_name", "suricata_agent_name"):
        if not isinstance(value[key], str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]{1,128}", value[key]
        ):
            raise ValueError("Invalid enrolled Wazuh agent name")
    for key in ("allowed_account_sids", "protected_account_sids"):
        values = value[key]
        if (
            not isinstance(values, list)
            or len(values) != len(set(values))
            or any(
                not isinstance(sid, str) or not re.fullmatch(r"S-1-5-21-\d+-\d+-\d+-\d+", sid)
                for sid in values
            )
        ):
            raise ValueError("Expected unique exact local account SIDs")
    if set(value["allowed_account_sids"]) & set(value["protected_account_sids"]):
        raise ValueError("Protected accounts cannot be action targets")
    if any(int(sid.rsplit("-", 1)[-1]) < 1000 for sid in value["allowed_account_sids"]):
        raise ValueError("Built-in Windows account SIDs cannot be action targets")
    if not isinstance(value["allowed_ips"], list) or not value["allowed_ips"]:
        raise ValueError("Enroll at least one lab peer IP for bounded response")
    allowed = [private_ip(x) for x in value["allowed_ips"]]
    if len(set(allowed)) != len(allowed) or set(allowed) & set(addresses.values()):
        raise ValueError("Allowed peer IPs must be unique and exclude all four protected VMs")
    if type(value["ttl_seconds"]) is not int or not 60 <= value["ttl_seconds"] <= 900:
        raise ValueError("TTL must be an integer from 60 through 900 seconds")
    actions = value["enabled_actions"]
    if (
        not isinstance(actions, list)
        or not actions
        or len(actions) != len(set(actions))
        or not (set(actions) <= {"block_ip", "disable_account", "quarantine"})
    ):
        raise ValueError("Unsupported or duplicate enabled action")
    if "disable_account" in actions and not value["allowed_account_sids"]:
        raise ValueError("Account disable requires enrolled local SIDs")
    return addresses


def write_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")
    path.chmod(0o600)


def make_certificates(output, soc_ip):
    """OpenSSL argv only; no command interpolation or private-key output."""

    def run(*args):
        subprocess.run(
            ["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
        )

    run(
        "req",
        "-x509",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-days",
        "30",
        "-keyout",
        str(output / "ca.key"),
        "-out",
        str(output / "ca.crt"),
        "-subj",
        "/CN=DATN Lab Response CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    )
    run(
        "req",
        "-new",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-keyout",
        str(output / "server.key"),
        "-out",
        str(output / "server.csr"),
        "-subj",
        f"/CN={soc_ip}",
    )
    extensions = output / "server.ext"
    extensions.write_text(
        f"subjectAltName=IP:{soc_ip},DNS:lab-autoresponse\n"
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n",
        encoding="ascii",
    )
    run(
        "x509",
        "-req",
        "-in",
        str(output / "server.csr"),
        "-CA",
        str(output / "ca.crt"),
        "-CAkey",
        str(output / "ca.key"),
        "-CAcreateserial",
        "-out",
        str(output / "server.crt"),
        "-days",
        "14",
        "-sha256",
        "-extfile",
        str(extensions),
    )
    for path in output.glob("*"):
        if path.is_file():
            path.chmod(0o600)


def create_bundle(enrollment, output, root, *, certificates=True):
    addresses = validate(enrollment)
    output, root = Path(output).resolve(), Path(root).resolve()
    if output == root or root in output.parents:
        raise ValueError("Private enrollment must be outside the Git checkout")
    if output.exists():
        raise FileExistsError(
            "Private output already exists; never regenerate an active enrollment"
        )
    for path in (root, output):
        if any(ch in str(path) for ch in ("\n", "\r", "$", '"')):
            raise ValueError("Checkout or enrollment path has unsupported Compose characters")
    # A restrictive umask applies to OpenSSL outputs too, before chmod runs.
    previous_umask = os.umask(0o077)
    try:
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        (output / ".gitignore").write_text("*\n", encoding="ascii")
        credentials = {
            role: secrets.token_urlsafe(32) for role in ("operator", "workflow", "ingest")
        }
        endpoint_token = secrets.token_urlsafe(32)
        credentials["executors"] = {enrollment["endpoint_id"]: endpoint_token}
        policy = {
            key: enrollment[key]
            for key in (
                "endpoint_id",
                "hostname",
                "allowed_ips",
                "allowed_account_sids",
                "protected_account_sids",
                "ttl_seconds",
                "enabled_actions",
            )
        }
        policy["protected_ips"] = sorted(set(addresses.values()))
        policy["management"] = [
            {"address": addresses["soc_ip"], "protocol": "TCP", "port": 8443},
            {"address": addresses["wazuh_ip"], "protocol": "TCP", "port": 1514},
        ]
        digest = policy_hash(policy)
        config = {
            "mode": "SHADOW",
            "bind": "0.0.0.0",
            "port": 8443,
            "internal_port": 8080,
            "tls_cert": "/private/server.crt",
            "tls_key": "/private/server.key",
            "model_archive": "/app/docs/lab-response/assets/model.tar.gz",
            "model_sha256": MODEL_SHA,
            "state_dir": "/state",
            "credentials": credentials,
            "endpoints": [{"policy": policy, "policy_sha256": digest}],
            "asset_bindings": {enrollment["endpoint_id"]: [enrollment["windows_agent_name"]]},
            "probability_floor": 0.9,
            "risk_floor": 0.65,
        }
        write_json(output / "service.json", config)
        write_json(output / "enrollment.json", enrollment)
        sources = {
            "version": "collection-sources-v1",
            "wazuh_archives_path": "/var/ossec/logs/archives/archives.json",
            "windows_agent_name": enrollment["windows_agent_name"],
            "windows_source_ips": [addresses["windows_ip"]],
            "correlation_window_seconds": 10.0,
            "suricata_agent_name": enrollment["suricata_agent_name"],
            "taxonomy_path": "config/suspicious-process-taxonomy.yaml",
            "scenario_catalog_path": "config/supplemental-catalog.yaml",
            "context_baseline_path": "/private/context-baseline.json",
            "collection_release_path": "evidence/supplemental-acceptance.json",
            "require_clean_bucket": True,
            "require_flow_counters": True,
            "require_online_parity": True,
            "late_arrival_grace_seconds": 60,
            "feature_scope": "full-window",
            "campaign_plan_path": "operator-logs/supplemental-plan.json",
        }
        write_json(output / "sources.yaml", sources)  # JSON is a strict YAML subset.
        for folder in ("windows", "forwarder", "state", "context-captures"):
            (output / folder).mkdir(mode=0o700)
        (output / "sqlite-tmp").mkdir(mode=0o700)
        write_json(
            output / "windows/endpoint.json",
            {
                "endpoint_id": enrollment["endpoint_id"],
                "service_url": f"https://{addresses['soc_ip']}:8443",
                "token": endpoint_token,
                "policy": policy,
                "policy_sha256": digest,
            },
        )
        write_json(
            output / "forwarder/forwarder.json",
            {
                "service_url": f"https://{addresses['soc_ip']}:8443",
                "token": credentials["ingest"],
                "ca_file": "/etc/datn-lab-forwarder/ca.crt",
                "archives_path": "/var/ossec/logs/archives/archives.json",
                "state_dir": "/var/lib/datn-lab-forwarder",
            },
        )
        for script in (root / "docs/lab-response/windows").glob("*.ps1"):
            shutil.copyfile(script, output / "windows" / script.name)
        if certificates:
            make_certificates(output, addresses["soc_ip"])
            for folder in ("windows", "forwarder"):
                shutil.copyfile(output / "ca.crt", output / folder / "ca.crt")
            ca_sha = hashlib.sha256((output / "ca.crt").read_bytes()).hexdigest()
        else:
            ca_sha = None
        # Compose values are paths/identities only. Credentials remain solely in service.json.
        values = {
            "LAB_ROOT": str(output),
            "CODE_ROOT": str(root),
            "LAB_BIND_IP": addresses["soc_ip"],
            "LAB_NETWORK": enrollment["docker_network"],
            "LAB_UID": str(os.getuid() if hasattr(os, "getuid") else 65532),
            "LAB_GID": str(os.getgid() if hasattr(os, "getgid") else 65532),
        }
        with (output / "compose.env").open("x", encoding="utf-8", newline="\n") as stream:
            for key, value in values.items():
                stream.write(f'{key}="{value}"\n')
        (output / "compose.env").chmod(0o600)
        result = {
            "status": "PREPARED_SHADOW",
            "private_root": str(output),
            "endpoint_id": enrollment["endpoint_id"],
            "policy_sha256": digest,
            "ca_certificate_sha256": ca_sha,
            "real_response_proven": False,
        }
        write_json(output / "prepared.json", result)
        return result
    finally:
        os.umask(previous_umask)


def main():
    if os.name == "posix" and os.geteuid() == 0:
        raise SystemExit("Run bootstrap as the normal Ubuntu operator, without sudo")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enrollment", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    result = create_bundle(
        json.loads(args.enrollment.read_text(encoding="utf-8-sig")), args.output, root
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

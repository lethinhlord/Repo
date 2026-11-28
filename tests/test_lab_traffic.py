"""Harmless traffic tests: loopback HTTP fixture and PowerShell validation only."""

import http.client
import importlib.util
import json
import shutil
import subprocess
import threading
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
TRAFFIC = ROOT / "docs/lab-response/traffic"


def module():
    spec = importlib.util.spec_from_file_location("lab_http_server", TRAFFIC / "lab_http_server.py")
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


@pytest.fixture
def server(tmp_path):
    implementation = module()
    log = (tmp_path / "http.jsonl").open("x", encoding="utf-8")
    instance = implementation.LabServer(("127.0.0.1", 0), {"127.0.0.1"}, log)
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield instance, tmp_path / "http.jsonl"
    instance.shutdown()
    instance.server_close()
    thread.join()
    log.close()


def request(instance, method="GET", path="/beacon", body=None, headers=None):
    connection = http.client.HTTPConnection(*instance.server_address, timeout=3)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    result = response.status, response.read(), response.getheader("Connection")
    connection.close()
    return result


def test_only_inert_beacon_get_post_and_bounded_lengths(server):
    instance, path = server
    assert request(instance) == (200, b"Z" * 512, "close")
    assert request(instance, "POST", "/beacon?run=abcdef12&n=1&z=1024&v=0", b"A" * 512) == (
        200,
        b"Z" * 1024,
        "close",
    )
    for target in ("/file", "/beacon?z=65537", "/beacon?z=2&z=3", "/beacon?run=bad"):
        assert request(instance, path=target)[0] in {400, 404}
    assert request(instance, "POST", body=b"x" * 65537)[0] == 413
    assert request(instance, "PUT")[0] == 501
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert records[0]["status"] == 200
    assert records[1]["received_bytes"] == 512
    assert records[1]["sent_bytes"] == 1024
    assert records[1]["run_nonce"] == "abcdef12"
    assert records[1]["started_at"].endswith("Z") and records[1]["ended_at"].endswith("Z")
    assert "AAAA" not in path.read_text()


def test_source_allowlist_and_cli_private_only(server):
    instance, _ = server
    instance.allowed_clients = {"10.20.0.10"}
    assert request(instance)[0] == 403
    implementation = module()
    for value in ("127.0.0.1", "0.0.0.0", "8.8.8.8", "::1", "10.1.2.0", "10.1.2.255"):
        with pytest.raises(ValueError):
            implementation.private_ipv4(value)
    assert implementation.private_ipv4("10.40.0.10") == "10.40.0.10"


def test_cli_never_overwrites_logs(tmp_path):
    log = tmp_path / "existing.jsonl"
    log.write_text("preserve\n")
    with pytest.raises(FileExistsError):
        module().main(["--bind", "10.40.0.10", "--allow-client", "10.20.0.10", "--log", str(log)])
    assert log.read_text() == "preserve\n"


@pytest.mark.skipif(not shutil.which("powershell"), reason="native PowerShell parser required")
def test_powershell_parses_and_rejects_bad_scope_before_network(tmp_path):
    script = TRAFFIC / "Invoke-LabTraffic.ps1"
    parse = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$tokens=$null;$errors=$null;"
            f"[Management.Automation.Language.Parser]::ParseFile('{script}',"
            "[ref]$tokens,[ref]$errors)|Out-Null; if($errors.Count){exit 1}",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert parse.returncode == 0, parse.stderr
    for peer, nonce in (("8.8.8.8", "abcdef12"), ("10.40.0.10", 'bad"value')):
        output = tmp_path / "output.json"
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(script),
                "-PeerIp",
                peer,
                "-RunNonce",
                nonce,
                "-Profile",
                "benign",
                "-OutputPath",
                str(output),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode != 0
        assert not output.exists()


def test_frozen_profile_data_matches_approved_development_catalog():
    source = (TRAFFIC / "Invoke-LabTraffic.ps1").read_text()
    definitions = yaml.safe_load((ROOT / "config/development-catalog.yaml").read_text())[
        "template_definitions"
    ]
    for key in ("tcp-api:benign", "tcp-api:malicious"):
        profile = definitions[key]["execution_profile"]
        for field in ("http_methods_csv", "request_body_bytes_csv", "base_intervals_seconds"):
            assert profile[field] in source
    assert "curl.exe" in source and "file:///C:/Windows/win.ini" in source

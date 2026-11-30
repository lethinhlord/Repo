"""Deployment bundle must be private, enrolled and inert until armed."""

import hashlib
import importlib.util
import itertools
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def bootstrap():
    spec = importlib.util.spec_from_file_location(
        "lab_bootstrap",
        ROOT / "docs/lab-response/deploy/bootstrap.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def example():
    return {
        "soc_ip": "10.90.0.2",
        "windows_ip": "10.90.0.3",
        "wazuh_ip": "10.90.0.4",
        "sensor_ip": "10.90.0.5",
        "endpoint_id": "lab-win11",
        "hostname": "WIN11-TARGET",
        "windows_agent_name": "WIN11-TARGET",
        "suricata_agent_name": "NET-SENSOR",
        "allowed_ips": ["10.90.0.9"],
        "allowed_account_sids": ["S-1-5-21-111-222-333-1001"],
        "protected_account_sids": [],
        "ttl_seconds": 180,
        "enabled_actions": ["block_ip", "disable_account"],
        "docker_network": "datn-week2-soar",
    }


def test_bundle_separates_credentials_and_never_arms_by_install(tmp_path):
    module = bootstrap()
    bundle = tmp_path / "private"
    result = module.create_bundle(example(), bundle, ROOT, certificates=False)
    sqlite_tmp = bundle / "sqlite-tmp"
    assert sqlite_tmp.is_dir() and not list(sqlite_tmp.iterdir())
    config = json.loads((bundle / "service.json").read_text())
    assert config["mode"] == "SHADOW"
    assert config["model_sha256"] == module.MODEL_SHA
    credentials = config["credentials"]
    keys = [credentials[x] for x in ("operator", "workflow", "ingest")]
    keys += list(credentials["executors"].values())
    assert len(set(keys)) == len(keys) and all(len(key) >= 43 for key in keys)
    endpoint = json.loads((bundle / "windows/endpoint.json").read_text())
    assert endpoint["token"] not in keys[:3]
    assert endpoint["policy_sha256"] == module.policy_hash(endpoint["policy"])
    assert "operator" not in (bundle / "windows/endpoint.json").read_text()
    forwarder = json.loads((bundle / "forwarder/forwarder.json").read_text())
    assert forwarder["token"] == credentials["ingest"]
    assert result["status"] == "PREPARED_SHADOW"
    assert (bundle / "sqlite-tmp").is_dir()
    with pytest.raises(FileExistsError):
        module.create_bundle(example(), bundle, ROOT, certificates=False)


@pytest.mark.parametrize(
    "change",
    [
        {"soc_ip": "0.0.0.0"},
        {"allowed_ips": ["10.90.0.4"]},
        {"allowed_ips": ["8.8.8.8"]},
        {"ttl_seconds": 901},
        {"hostname": "$(bad)"},
        {"enabled_actions": ["run_script"]},
        {"docker_network": "name with space"},
    ],
)
def test_bad_or_protected_enrollment_is_rejected_without_files(tmp_path, change):
    value = example() | change
    with pytest.raises(ValueError):
        bootstrap().create_bundle(value, tmp_path / "private", ROOT, certificates=False)
    assert not (tmp_path / "private").exists()


def test_compose_never_exposes_unencrypted_workflow_listener():
    text = (ROOT / "docs/lab-response/deploy/compose.yaml").read_text()
    assert '"${LAB_BIND_IP}:8443:8443"' in text
    assert "8080:8080" not in text
    assert "privileged:" not in text and "docker.sock" not in text
    assert "read_only: true" in text and "cap_drop: [ALL]" in text


def test_four_vm_layout_allows_controller_on_wazuh_host(tmp_path):
    value = example()
    value["soc_ip"] = value["wazuh_ip"]
    bootstrap().create_bundle(value, tmp_path / "private", ROOT, certificates=False)
    endpoint = json.loads((tmp_path / "private/windows/endpoint.json").read_text())
    assert endpoint["service_url"] == "https://10.90.0.4:8443"
    assert len(endpoint["policy"]["protected_ips"]) == 3


def test_workflow_is_imported_inactive_and_uses_credential():
    workflow = json.loads((ROOT / "docs/lab-response/n8n/lab-response.json").read_text())
    assert workflow["active"] is False
    request = next(node for node in workflow["nodes"] if node["type"].endswith("httpRequest"))
    assert request["parameters"]["url"] == "http://lab-autoresponse:8080/v1/workflow/tick"
    assert request["parameters"]["genericAuthType"] == "httpHeaderAuth"
    assert "Authorization" not in json.dumps(workflow)


def test_capture_skips_existing_partial_line_and_publishes_only_complete_new_rows(
    tmp_path,
    monkeypatch,
):
    spec = importlib.util.spec_from_file_location(
        "capture_baseline",
        ROOT / "docs/lab-response/deploy/capture-baseline.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = tmp_path / "archives.json"
    source.write_bytes(b'{"old":1}\n{"old_partial":')
    ticks = itertools.count()
    monkeypatch.setattr(module.time, "monotonic", lambda: next(ticks))
    appended = False

    def append_new(_):
        nonlocal appended
        if not appended:
            with source.open("ab") as stream:
                stream.write(b'2}\n{"fresh":3}\n{"not_complete":')
            appended = True

    monkeypatch.setattr(module.time, "sleep", append_new)
    output = tmp_path / "capture.jsonl"
    result = module.capture(source, output, 30)
    assert result["records"] == 1
    assert output.read_bytes() == b'{"fresh":3}\n'
    assert not output.with_name("capture.jsonl.partial").exists()


def test_public_assets_match_owner_archive_and_contain_feature_only_smoke_rows():
    assets = ROOT / "docs/lab-response/assets"
    manifest = json.loads((assets / "manifest.json").read_text())
    assert (
        hashlib.sha256((assets / "model.tar.gz").read_bytes()).hexdigest() == bootstrap().MODEL_SHA
    )
    assert (
        hashlib.sha256((assets / "smoke.jsonl").read_bytes()).hexdigest()
        == (manifest["smoke_sha256"])
    )
    rows = [json.loads(line) for line in (assets / "smoke.jsonl").read_text().splitlines()]
    assert len(rows) == 4
    assert {row["family"] for row in rows} == {"account", "c2"}
    assert all(set(row) == {"run_id", "family", "features"} for row in rows)
    assert all(type(v) in (float, int) for row in rows for v in row["features"].values())

#!/usr/bin/env bash
# Run on the Wazuh manager. Never changes Archives content or Wazuh configuration.
set -euo pipefail
if [[ ${EUID} -ne 0 || $# -ne 1 ]]; then
  echo 'Usage: sudo bash install-forwarder.sh /absolute/private/forwarder-bundle' >&2
  exit 2
fi
bundle=$(realpath -- "$1")
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../lab_runtime" && pwd)
for file in "$bundle/forwarder.json" "$bundle/ca.crt" \
  "$source_dir/__init__.py" "$source_dir/forwarder.py" "$source_dir/wire.py"; do
  if [[ ! -f "$file" || -L "$file" ]]; then
    echo 'Missing or symlinked forwarder input; preserve the bundle and review.' >&2
    exit 1
  fi
done
command -v python3 >/dev/null
command -v openssl >/dev/null
command -v systemctl >/dev/null
python3 - "$bundle/forwarder.json" <<'PY'
import json, pathlib, sys
c=json.loads(pathlib.Path(sys.argv[1]).read_text())
if set(c) != {'service_url','token','ca_file','archives_path','state_dir'}:
    raise SystemExit('Forwarder config keys differ from the deployment contract')
if c['archives_path'] != '/var/ossec/logs/archives/archives.json':
    raise SystemExit('This installer only enrolls the native Wazuh Archives path')
if c['ca_file'] != '/etc/datn-lab-forwarder/ca.crt' or (
    c['state_dir'] != '/var/lib/datn-lab-forwarder'
):
    raise SystemExit('Forwarder paths differ from the protected service layout')
if not c['service_url'].startswith('https://') or len(c['token']) < 32:
    raise SystemExit('HTTPS and an enrolled ingest credential are required')
PY
openssl x509 -in "$bundle/ca.crt" -noout -checkend 3600 >/dev/null
if [[ -e /etc/datn-lab-forwarder/forwarder.json ]]; then
  echo 'Existing enrollment detected; preserve its checkpoint and credentials. Review before upgrade.' >&2
  exit 1
fi
getent group wazuh >/dev/null
if ! id datn-lab-forwarder >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/datn-lab-forwarder --shell /usr/sbin/nologin \
    --groups wazuh datn-lab-forwarder
fi
runuser -u datn-lab-forwarder -- test -r /var/ossec/logs/archives/archives.json || {
  echo 'Service user cannot read Archives. Review native Wazuh group permissions; do not chmod logs publicly.' >&2
  exit 1
}
install -d -o root -g root -m 0755 /opt/datn-lab-forwarder /opt/datn-lab-forwarder/lab_runtime
install -o root -g root -m 0644 "$source_dir/__init__.py" "$source_dir/forwarder.py" \
  "$source_dir/wire.py" /opt/datn-lab-forwarder/lab_runtime/
install -d -o root -g datn-lab-forwarder -m 0750 /etc/datn-lab-forwarder
install -d -o datn-lab-forwarder -g datn-lab-forwarder -m 0700 /var/lib/datn-lab-forwarder
install -o datn-lab-forwarder -g datn-lab-forwarder -m 0600 "$bundle/forwarder.json" \
  /etc/datn-lab-forwarder/forwarder.json
install -o root -g datn-lab-forwarder -m 0640 "$bundle/ca.crt" /etc/datn-lab-forwarder/ca.crt
cat > /etc/systemd/system/datn-lab-forwarder.service <<'UNIT'
[Unit]
Description=DATN fresh-only Wazuh Archives forwarder
After=network-online.target wazuh-manager.service
Wants=network-online.target
StartLimitIntervalSec=600
StartLimitBurst=3

[Service]
Type=simple
User=datn-lab-forwarder
Group=datn-lab-forwarder
SupplementaryGroups=wazuh
Environment=PYTHONPATH=/opt/datn-lab-forwarder
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 -B -m lab_runtime.forwarder --config /etc/datn-lab-forwarder/forwarder.json
Restart=on-failure
RestartSec=10
# Exit 2 = REVIEW_REQUIRED (stream preserved for an operator). Do not restart-loop into
# "Start request repeated too quickly"; see FORWARDER-ROTATION.md for recovery.
RestartPreventExitStatus=2
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/datn-lab-forwarder
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=128M

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now datn-lab-forwarder.service
systemctl --no-pager --full status datn-lab-forwarder.service
echo 'Fresh forwarding starts at current EOF. It does not replay old runs. Check journal for TLS/read failures.'

#!/usr/bin/env bash
# Run on the Wazuh manager to update an EXISTING forwarder in place.
# Keeps /etc/datn-lab-forwarder (config, CA) and /var/lib/datn-lab-forwarder (checkpoint,
# review, history) untouched; only replaces the code and adds the review-stop drop-in.
set -euo pipefail
if [[ ${EUID} -ne 0 || $# -ne 0 ]]; then
  echo 'Usage: sudo bash upgrade-forwarder.sh' >&2
  exit 2
fi
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../lab_runtime" && pwd)
for file in "$source_dir/__init__.py" "$source_dir/forwarder.py" "$source_dir/wire.py"; do
  if [[ ! -f "$file" || -L "$file" ]]; then
    echo 'Missing or symlinked forwarder source; review the checkout.' >&2
    exit 1
  fi
done
if [[ ! -f /etc/datn-lab-forwarder/forwarder.json ]]; then
  echo 'No existing enrollment; use install-forwarder.sh instead.' >&2
  exit 1
fi
python3 -B -c 'import ast,sys; [ast.parse(open(f).read()) for f in sys.argv[1:]]' \
  "$source_dir/__init__.py" "$source_dir/forwarder.py" "$source_dir/wire.py"
systemctl stop datn-lab-forwarder.service || true
install -o root -g root -m 0644 "$source_dir/__init__.py" "$source_dir/forwarder.py" \
  "$source_dir/wire.py" /opt/datn-lab-forwarder/lab_runtime/
install -d -o root -g root -m 0755 /etc/systemd/system/datn-lab-forwarder.service.d
cat > /etc/systemd/system/datn-lab-forwarder.service.d/10-review-stop.conf <<'UNIT'
[Service]
# Exit 2 = REVIEW_REQUIRED: stop cleanly instead of looping into the start limit.
RestartPreventExitStatus=2
UNIT
systemctl daemon-reload
systemctl reset-failed datn-lab-forwarder.service || true
if [[ -f /var/lib/datn-lab-forwarder/review.json ]]; then
  echo 'A review is pending. Run the inventory (FORWARDER-ROTATION.md) before starting.' >&2
  exit 3
fi
systemctl start datn-lab-forwarder.service
systemctl --no-pager --full status datn-lab-forwarder.service

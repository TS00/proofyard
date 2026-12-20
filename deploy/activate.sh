#!/bin/bash
# Runs on the droplet as root after install-app.sh: starts the service, opens ingress, registers the hub tile.
set -euo pipefail
[[ "$EUID" == 0 ]]
cd /opt/proofyard/current

systemctl start proofyard.service
for _ in $(seq 1 20); do
    if curl -fsS --max-time 2 http://127.0.0.1:8790/proofyard/healthz >/dev/null; then ok=1; break; fi
    sleep 0.5
done
[[ "${ok:-0}" == 1 ]] || { echo "Proofyard did not become healthy; ingress left closed." >&2; exit 1; }
systemctl enable proofyard.service

python3 - <<'PY'
import json
import os
from pathlib import Path
import tempfile

hub = Path("/var/www/lab")
javascript = hub / "app.js"
manifest = hub / "apps.json"
if "const healthURL = app.healthUrl || app.url;" not in javascript.read_text():
    raise SystemExit("The hub does not support healthUrl yet; ingress left closed. Activate PNM first or patch the hub.")

data = json.loads(manifest.read_text())
entry = {
    "id": "proofyard", "name": "Proofyard", "icon": "⊢", "category": "Research",
    "tagline": "Verified systems code challenges with signed, recomputable receipts.",
    "url": "/proofyard/", "healthUrl": "/proofyard/healthz", "mode": "embed",
    "tags": ["Kani", "Verus", "CBMC", "Agents"],
}
for app in data["apps"]:
    if app.get("id") == "proofyard":
        if app.get("url") != entry["url"]:
            raise SystemExit("An unrelated Proofyard hub entry already exists.")
        app.update(entry)
        break
else:
    data["apps"].append(entry)

with tempfile.NamedTemporaryFile(dir=manifest.parent, prefix=".proofyard-hub-", delete=False) as file:
    file.write((json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode())
    os.fchmod(file.fileno(), manifest.stat().st_mode & 0o777)
os.replace(file.name, manifest)
PY

install -m 0644 /dev/null /etc/nginx/proofyard-ingress.enabled
echo "Proofyard ingress active at https://lab.ixxa.com/proofyard/."

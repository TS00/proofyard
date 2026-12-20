#!/bin/bash
# Runs on the droplet as root from inside an uploaded release directory.
set -euo pipefail

release="$(cd "$(dirname "$0")/.." && pwd -P)"
[[ "$EUID" == 0 && "$release" =~ ^/opt/proofyard/releases/[0-9a-f]{40}\.[a-zA-Z0-9]+$ ]]
[[ -s "$release/keys/runner-ed25519.pub" ]]
[[ -f "$release/packages/web/server/src/index.js" ]]

if ! id proofyard >/dev/null 2>&1; then
    useradd --system --user-group --home-dir /var/lib/proofyard --shell /usr/sbin/nologin proofyard
fi
install -d -m 0750 -o proofyard -g proofyard /var/lib/proofyard
npm ci --prefix "$release" --omit=dev --workspace @proofyard/web-server

# Secrets are generated once, on the droplet. Copy RUNNER_HMAC_SECRET to the Spark runner
# out of band (it is never printed here); rotate by editing the file and restarting both ends.
if [[ ! -e /etc/proofyard.env ]]; then
    umask 077
    {
        echo "RUNNER_HMAC_SECRET=$(openssl rand -hex 32)"
        echo "TOKEN_PEPPER=$(openssl rand -hex 32)"
    } > /etc/proofyard.env
    chmod 0600 /etc/proofyard.env
fi

install -m 0644 "$release/deploy/proofyard.service" /etc/systemd/system/proofyard.service

nginx_base=/etc/nginx
backup="$(mktemp -d /tmp/proofyard-nginx.XXXXXXXX)"
paths=(
    sites-available/lab.ixxa.com.conf
    snippets/proofyard-lab.conf
    snippets/proofyard-proxy.conf
)
for path in "${paths[@]}"; do
    if [[ -e "$nginx_base/$path" || -L "$nginx_base/$path" ]]; then
        mkdir -p "$backup/$(dirname "$path")"
        cp -a "$nginx_base/$path" "$backup/$path"
    fi
done
restore_nginx() {
    local path
    for path in "${paths[@]}"; do
        if [[ -e "$backup/$path" || -L "$backup/$path" ]]; then
            cp -a --remove-destination "$backup/$path" "$nginx_base/$path"
        else
            rm -f -- "$nginx_base/$path"
        fi
    done
}
rollback() {
    restore_nginx
    rm -rf -- "$backup"
}
trap rollback EXIT

install -m 0644 "$release/deploy/nginx/proofyard-lab.conf" "$nginx_base/snippets/proofyard-lab.conf"
install -m 0644 "$release/deploy/nginx/proofyard-proxy.conf" "$nginx_base/snippets/proofyard-proxy.conf"
python3 - <<'PY'
from pathlib import Path
import os
import tempfile

lab = Path("/etc/nginx/sites-available/lab.ixxa.com.conf")
before = lab.read_text()
include = "    include /etc/nginx/snippets/proofyard-lab.conf;\n"
if include not in before:
    anchor = "    location / {\n"
    if before.count(anchor) != 1:
        raise SystemExit("Cannot identify the lab root location uniquely; no lab edit made.")
    after = before.replace(anchor, include + "\n" + anchor, 1)
    with tempfile.NamedTemporaryFile(dir=lab.parent, prefix=".lab-proofyard-", delete=False) as file:
        file.write(after.encode())
        os.fchmod(file.fileno(), lab.stat().st_mode & 0o777)
    os.replace(file.name, lab)
PY
nginx -t
systemctl reload nginx
trap - EXIT
rm -rf -- "$backup"

old="$(readlink /opt/proofyard/current || true)"
ln -s "$release" "$release/current-next"
mv -Tf "$release/current-next" /opt/proofyard/current
systemctl daemon-reload
if systemctl is-active --quiet proofyard.service; then
    if ! systemctl restart proofyard.service; then
        [[ -n "$old" ]] && ln -sfn "$old" /opt/proofyard/current
        systemctl restart proofyard.service
        exit 1
    fi
fi

# Keep the five newest releases, never the live one.
live="$(readlink -f /opt/proofyard/current)"
mapfile -t stale < <(find /opt/proofyard/releases -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -rn | tail -n +6 | cut -d' ' -f2-)
for dir in "${stale[@]}"; do
    [[ "$(readlink -f "$dir")" != "$live" ]] && rm -rf -- "$dir"
done

if [[ ! -e /etc/nginx/proofyard-ingress.enabled ]]; then
    echo "Proofyard staged; /proofyard/ remains closed until deploy/activate.sh runs."
fi

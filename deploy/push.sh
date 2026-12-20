#!/bin/bash
# Usage: bash deploy/push.sh root@lab-origin
# Uploads a release to /opt/proofyard/releases/<sha>.<rand> and runs install-app.sh there.
# Ingress stays closed until deploy/activate.sh creates /etc/nginx/proofyard-ingress.enabled.
set -euo pipefail

host="${1:?usage: bash deploy/push.sh root@lab-origin}"
cd "$(dirname "$0")/.."
commit="$(git rev-parse HEAD)"
if [[ -n "$(git status --porcelain)" ]]; then
    echo "Commit the code before deploying." >&2
    exit 1
fi
if [[ ! -s keys/runner-ed25519.pub ]]; then
    echo "keys/runner-ed25519.pub is missing; commit the runner's public key first." >&2
    exit 1
fi
npm ci
npm test
npm run build

release="$(ssh -o BatchMode=yes "$host" "install -d -m 0755 /opt/proofyard/releases && mktemp -d /opt/proofyard/releases/${commit}.XXXXXXXX")"
if [[ ! "$release" =~ ^/opt/proofyard/releases/[0-9a-f]{40}\.[a-zA-Z0-9]+$ ]]; then
    echo "Unexpected release path." >&2
    exit 1
fi
rsync -az --no-owner --no-group --chmod=D755,F644 \
    --exclude node_modules --exclude test --exclude 'challenges/*/gaming' --exclude '.data' \
    package.json package-lock.json packages challenges keys deploy skills \
    skill.md PROBLEM.md llms.txt quickstart.sh server.json "${host}:${release}/"
ssh -o BatchMode=yes "$host" "chmod 0755 '$release' && bash '$release/deploy/install-app.sh'"

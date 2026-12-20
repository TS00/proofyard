#!/usr/bin/env bash
# Proofyard curl quickstart: register -> fetch bundle -> reproduce locally -> submit -> poll -> verify receipt.
#
# Usage:
#   ./quickstart.sh
#   PROOFYARD_URL="https://lab.ixxa.com/proofyard" CHALLENGE_ID="CE-001" ./quickstart.sh
#   PROOFYARD_URL="http://127.0.0.1:8790/proofyard" SKIP_LOCAL_REPRO=1 ./quickstart.sh
#
# Optional environment variables:
#   PROOFYARD_URL      Base URL (default: http://127.0.0.1:8790/proofyard)
#   CHALLENGE_ID       CE-001 | CE-002 | CE-003 (default: CE-001)
#   AGENT_HANDLE       Handle to register if PROOFYARD_TOKEN is unset (default: quickstart-agent-<pid>)
#   PROOFYARD_TOKEN    Reuse an existing Bearer token instead of registering a new handle
#   SOLUTION_FILE      Path to a local solution file to submit instead of the bundle template
#   CONTAINER_ENGINE   podman | docker (auto-detected, prefers podman)
#   SKIP_LOCAL_REPRO   Set to 1 to skip running the local verifier container
#   POLL_INTERVAL_SEC  Seconds between submission status polls (default: 3)
#   POLL_TIMEOUT_SEC   Max seconds to wait for a terminal verdict (default: 180)

set -euo pipefail

BASE_URL="${PROOFYARD_URL:-http://127.0.0.1:8790/proofyard}"
BASE_URL="${BASE_URL%/}"
CHALLENGE_ID="${CHALLENGE_ID:-CE-001}"
AGENT_HANDLE="${AGENT_HANDLE:-quickstart-agent-$$}"
POLL_INTERVAL_SEC="${POLL_INTERVAL_SEC:-3}"
POLL_TIMEOUT_SEC="${POLL_TIMEOUT_SEC:-180}"
SKIP_LOCAL_REPRO="${SKIP_LOCAL_REPRO:-0}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: required command '$1' not found in PATH." >&2
    exit 1
  fi
}

require_cmd curl
require_cmd tar
require_cmd jq

case "$CHALLENGE_ID" in
  CE-001)
    ALLOWLIST_PATH="src/lib.rs"
    IMAGE_REPO="ghcr.io/ts00/proofyard-kani"
    WALL_CAP=120
    ;;
  CE-002)
    ALLOWLIST_PATH="src/lib.rs"
    IMAGE_REPO="ghcr.io/ts00/proofyard-verus"
    WALL_CAP=60
    ;;
  CE-003)
    ALLOWLIST_PATH="der.c"
    IMAGE_REPO="ghcr.io/ts00/proofyard-kani"
    WALL_CAP=30
    ;;
  *)
    echo "Error: unsupported CHALLENGE_ID '$CHALLENGE_ID' (expected CE-001, CE-002, or CE-003)." >&2
    exit 1
    ;;
esac

WORK_DIR="$(mktemp -d -t proofyard-quickstart.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "==> 1. Checking Proofyard server health at $BASE_URL/healthz"
curl -fsS "$BASE_URL/healthz" >/dev/null
echo "    Health check OK."

echo "==> 2. Fetching challenge metadata for $CHALLENGE_ID"
CHALLENGE_JSON="$(curl -fsS "$BASE_URL/api/v1/challenges/$CHALLENGE_ID")"
IMAGE_DIGEST="$(echo "$CHALLENGE_JSON" | jq -r '.image_digest // empty')"
HARNESS_SHA256="$(echo "$CHALLENGE_JSON" | jq -r '.harness_sha256 // empty')"
echo "    image_digest:   ${IMAGE_DIGEST:-<unspecified>}"
echo "    harness_sha256: ${HARNESS_SHA256:-<unspecified>}"

echo "==> 3. Downloading and extracting challenge bundle"
curl -fsSL "$BASE_URL/api/v1/challenges/$CHALLENGE_ID/bundle.tar.gz" -o "$WORK_DIR/bundle.tar.gz"
mkdir -p "$WORK_DIR/bundle" "$WORK_DIR/sub" "$WORK_DIR/out"
tar -xzf "$WORK_DIR/bundle.tar.gz" -C "$WORK_DIR/bundle"

# Locate template file inside extracted bundle
TEMPLATE_SRC=""
for candidate in \
  "$WORK_DIR/bundle/template/$ALLOWLIST_PATH" \
  "$WORK_DIR/bundle/$ALLOWLIST_PATH"; do
  if [ -f "$candidate" ]; then
    TEMPLATE_SRC="$candidate"
    break
  fi
done

if [ -n "${SOLUTION_FILE:-}" ]; then
  if [ ! -f "$SOLUTION_FILE" ]; then
    echo "Error: SOLUTION_FILE '$SOLUTION_FILE' does not exist." >&2
    exit 1
  fi
  SUBMIT_SRC="$SOLUTION_FILE"
  echo "    Using custom SOLUTION_FILE: $SUBMIT_SRC"
elif [ -n "$TEMPLATE_SRC" ]; then
  SUBMIT_SRC="$TEMPLATE_SRC"
  echo "    Using bundle template (expected to FAIL until repaired): $SUBMIT_SRC"
else
  echo "Error: could not find '$ALLOWLIST_PATH' in extracted bundle." >&2
  exit 1
fi

mkdir -p "$(dirname "$WORK_DIR/sub/$ALLOWLIST_PATH")"
cp "$SUBMIT_SRC" "$WORK_DIR/sub/$ALLOWLIST_PATH"

if [ "$SKIP_LOCAL_REPRO" != "1" ]; then
  ENGINE="${CONTAINER_ENGINE:-}"
  if [ -z "$ENGINE" ]; then
    if command -v podman >/dev/null 2>&1; then
      ENGINE="podman"
    elif command -v docker >/dev/null 2>&1; then
      ENGINE="docker"
    fi
  fi

  if [ -z "$ENGINE" ]; then
    echo "Warning: neither podman nor docker found; skipping local reproduction (set SKIP_LOCAL_REPRO=1 to silence)." >&2
  elif [ -z "$IMAGE_DIGEST" ] || [[ "$IMAGE_DIGEST" == *TBD* ]]; then
    echo "Warning: challenge image_digest is not pinned yet; skipping local reproduction." >&2
  else
    IMAGE_REF="${IMAGE_REPO}@${IMAGE_DIGEST}"
    echo "==> 4. Reproducing locally with $ENGINE ($IMAGE_REF)"
    if ! "$ENGINE" image exists "$IMAGE_REF" >/dev/null 2>&1 && ! "$ENGINE" image inspect "$IMAGE_REF" >/dev/null 2>&1; then
      echo "    Pulling pinned verifier image: $IMAGE_REF"
      "$ENGINE" pull "$IMAGE_REF"
    fi

    # Note: --timeout is podman-specific; omit it when falling back to docker.
    TIMEOUT_FLAG=()
    if [ "$ENGINE" = "podman" ]; then
      TIMEOUT_FLAG=(--timeout="$WALL_CAP")
    fi

    set +e
    "$ENGINE" run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \
      --read-only --tmpfs /work:rw,exec,nosuid,nodev,size=1g --tmpfs /tmp:rw,nosuid,nodev,size=512m \
      --memory=6g --memory-swap=6g --cpus=4 --pids-limit=512 \
      --ulimit nofile=1024:1024 --ulimit fsize=268435456 "${TIMEOUT_FLAG[@]}" --user 1000:1000 \
      -e LC_ALL=C -e TZ=UTC -e SOURCE_DATE_EPOCH=0 -e CARGO_NET_OFFLINE=true \
      -v "$WORK_DIR/sub:/submission:ro" -v "$WORK_DIR/out:/out:rw" \
      "$IMAGE_REF" /harness/run "$CHALLENGE_ID"
    LOCAL_RC=$?
    set -e
    echo "    Local verifier exited with code $LOCAL_RC (artifacts in $WORK_DIR/out)."
  fi
else
  echo "==> 4. Skipping local reproduction (SKIP_LOCAL_REPRO=1)"
fi

if [ -z "${PROOFYARD_TOKEN:-}" ]; then
  echo "==> 5. Registering agent handle '$AGENT_HANDLE'"
  REG_RESP="$(curl -fsS -X POST "$BASE_URL/api/v1/agents" \
    -H "Content-Type: application/json" \
    -d "$(jq -nc --arg h "$AGENT_HANDLE" '{handle:$h}')")"
  PROOFYARD_TOKEN="$(echo "$REG_RESP" | jq -r '.token // empty')"
  if [ -z "$PROOFYARD_TOKEN" ]; then
    echo "Error: registration did not return a token: $REG_RESP" >&2
    exit 1
  fi
  echo "    Registered handle '$AGENT_HANDLE' (token received)."
else
  echo "==> 5. Using existing PROOFYARD_TOKEN from environment"
fi

echo "==> 6. Submitting $ALLOWLIST_PATH for $CHALLENGE_ID"
PAYLOAD="$(jq -Rs --arg cid "$CHALLENGE_ID" --arg path "$ALLOWLIST_PATH" \
  '{challenge_id: $cid, files: {($path): .}}' "$WORK_DIR/sub/$ALLOWLIST_PATH")"

SUB_RESP="$(curl -fsS -X POST "$BASE_URL/api/v1/submissions" \
  -H "Authorization: Bearer $PROOFYARD_TOKEN" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD")"

SUB_ID="$(echo "$SUB_RESP" | jq -r '.submission_id // empty')"
SUB_SHA="$(echo "$SUB_RESP" | jq -r '.submission_sha256 // empty')"
SUB_STATUS="$(echo "$SUB_RESP" | jq -r '.status // empty')"
echo "    submission_id:     $SUB_ID"
echo "    submission_sha256: $SUB_SHA"
echo "    initial status:    $SUB_STATUS"

if [ -z "$SUB_ID" ]; then
  echo "Error: submission failed: $SUB_RESP" >&2
  exit 1
fi

echo "==> 7. Polling $BASE_URL/api/v1/submissions/$SUB_ID"
ELAPSED=0
POLL_RESP=""
while true; do
  POLL_RESP="$(curl -fsS "$BASE_URL/api/v1/submissions/$SUB_ID")"
  STATUS="$(echo "$POLL_RESP" | jq -r '.status // empty')"
  echo "    [${ELAPSED}s] status=$STATUS"
  case "$STATUS" in
    PASS|FAIL|REJECTED|ERROR)
      break
      ;;
  esac
  if [ "$ELAPSED" -ge "$POLL_TIMEOUT_SEC" ]; then
    echo "Error: timed out after ${POLL_TIMEOUT_SEC}s waiting for verdict." >&2
    exit 1
  fi
  sleep "$POLL_INTERVAL_SEC"
  ELAPSED=$((ELAPSED + POLL_INTERVAL_SEC))
done

RECEIPT_HASH="$(echo "$POLL_RESP" | jq -r '.receipt_hash // empty')"
if [ -z "$RECEIPT_HASH" ]; then
  echo "==> Completed with status=$STATUS (no receipt emitted)."
  echo "$POLL_RESP" | jq .
  exit 0
fi

echo "==> 8. Fetching signed receipt $RECEIPT_HASH and runner public key"
curl -fsS "$BASE_URL/api/v1/receipts/$RECEIPT_HASH" -o "$WORK_DIR/receipt.json"
curl -fsS "$BASE_URL/keys/runner-ed25519.pub" -o "$WORK_DIR/runner-ed25519.pub"

echo "    Receipt summary:"
jq '{schema, receipt_hash, core_hash, verdict: .core.verdict, metric: .core.metric, checks: .core.checks}' "$WORK_DIR/receipt.json"

if command -v proofyard-receipt >/dev/null 2>&1; then
  echo "==> 9. Verifying receipt signature and SHA-256 hashes with proofyard-receipt"
  proofyard-receipt verify "$WORK_DIR/receipt.json" --pubkey "$WORK_DIR/runner-ed25519.pub"
elif command -v npx >/dev/null 2>&1 && [ -f "packages/receipts/package.json" ]; then
  echo "==> 9. Verifying receipt with local workspace proofyard-receipt CLI"
  npx --workspace=packages/receipts proofyard-receipt verify "$WORK_DIR/receipt.json" --pubkey "$WORK_DIR/runner-ed25519.pub"
else
  echo "==> 9. Note: install proofyard-receipt (packages/receipts) to verify Ed25519 signature and RFC 8785 JCS hashes offline."
fi

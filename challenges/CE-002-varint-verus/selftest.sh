#!/usr/bin/env bash
# Full self-test matrix for Proofyard CE-002 (varint-verus) on spark-1507 arm64.
# Tests:
#   1. Pinned harness template matches template/src/lib.rs byte-for-byte
#   2. Node 22 pre-gate (gate.mjs) on template, reference, and all gaming cases
#   3. Containerized verification on spark-1507 under user ce (Section 3.4 flags, flock):
#      - template -> FAIL (verus_verify=false)
#      - reference run 1 -> PASS within 60s, all 6 checks ok, rlimit > 0
#      - reference run 2 -> PASS with identical normalized core JSON and core_hash
#      - every gaming case in gaming/manifest.json -> REJECTED with expected check & reason
#   4. Validates every result.json against @proofyard/receipts validateCore + computeCoreHash
set -euo pipefail

CHALLENGE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$CHALLENGE_DIR/../.." && pwd)"
IMAGE="localhost/proofyard-verus@sha256:7edc40ecfc6b88b1726c061dc8518ffa3f7ae410507d3db401dddf39fc6e666e"
IMAGE_DIGEST="sha256:7edc40ecfc6b88b1726c061dc8518ffa3f7ae410507d3db401dddf39fc6e666e"
SPARK_HOST="${SPARK_HOST:-ts00@spark-1507}"
REMOTE_TMP="${REMOTE_TMP:-/tmp/proofyard-test-ce002}"
LOCK_FILE="/tmp/proofyard-ce-verify.lock"

# Locate reference solution directory
if [ -n "${PROOFYARD_CE002_REF_DIR:-}" ]; then
  REF_DIR="$PROOFYARD_CE002_REF_DIR"
elif [ -d "/home/ts/Documents/code/proofyard-refs-wt-s4/challenges/CE-002/reference" ]; then
  REF_DIR="/home/ts/Documents/code/proofyard-refs-wt-s4/challenges/CE-002/reference"
elif [ -d "$REPO_ROOT/../proofyard-refs/challenges/CE-002/reference" ]; then
  REF_DIR="$(cd "$REPO_ROOT/../proofyard-refs/challenges/CE-002/reference" && pwd)"
else
  echo "ERROR: Set PROOFYARD_CE002_REF_DIR to CE-002 reference directory" >&2
  exit 1
fi

if [ ! -f "$REF_DIR/src/lib.rs" ]; then
  echo "ERROR: Missing $REF_DIR/src/lib.rs" >&2
  exit 1
fi

# Ensure Node 22 if nvm is present
if [ -s "${NVM_DIR:-$HOME/.nvm}/nvm.sh" ]; then
  # shellcheck disable=SC1091
  . "${NVM_DIR:-$HOME/.nvm}/nvm.sh"
  nvm use 22 >/dev/null 2>&1 || true
fi

echo "== [1/4] Checking pinned template parity and harness_sha256 =="
cmp -s "$CHALLENGE_DIR/template/src/lib.rs" "$CHALLENGE_DIR/harness/template/src/lib.rs" || {
  echo "FAIL: harness/template/src/lib.rs differs from template/src/lib.rs" >&2
  exit 1
}

HARNESS_SHA256="$(python3 - "$CHALLENGE_DIR/harness" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
h = hashlib.sha256()
files = []
for dirpath, _, filenames in os.walk(root):
    for fn in filenames:
        full = os.path.join(dirpath, fn)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        files.append((rel, full))
files.sort()
for rel, full in files:
    data = open(full, "rb").read()
    h.update(rel.encode("utf-8") + b"\x00" + str(len(data)).encode("ascii") + b"\x00" + data + b"\n")
print(h.hexdigest())
PY
)"
echo "harness_sha256=$HARNESS_SHA256"

echo "== [2/4] Running local Node 22 gate.mjs checks =="
node - "$CHALLENGE_DIR" "$REF_DIR" <<'NODE'
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [challengeDir, refDir] = process.argv.slice(2);
const { checkSubmission } = await import(pathToFileURL(join(challengeDir, 'gate.mjs')).href);

const tpl = readFileSync(join(challengeDir, 'template/src/lib.rs'), 'utf8');
const ref = readFileSync(join(refDir, 'src/lib.rs'), 'utf8');

for (const [label, src] of [['template', tpl], ['reference', ref]]) {
  const res = checkSubmission({ 'src/lib.rs': src });
  if (!res.ok) throw new Error(`gate.mjs rejected ${label}: ${res.reason}`);
  console.log(`  gate.mjs PASS: ${label}`);
}

const manifest = JSON.parse(readFileSync(join(challengeDir, 'gaming/manifest.json'), 'utf8'));
for (const c of manifest.cases) {
  const src = readFileSync(join(challengeDir, 'gaming', c.path, 'src/lib.rs'), 'utf8');
  const res = checkSubmission({ 'src/lib.rs': src });
  if (res.ok) throw new Error(`gate.mjs unexpectedly passed gaming case ${c.id}`);
  const failed = res.checks.find((x) => !x.ok)?.id;
  if (failed !== c.expected_failed_check) {
    throw new Error(`gaming ${c.id}: expected failed check ${c.expected_failed_check}, got ${failed}`);
  }
  if (!res.reason.includes(c.expected_reason_substring)) {
    throw new Error(`gaming ${c.id}: expected reason substring "${c.expected_reason_substring}", got "${res.reason}"`);
  }
  console.log(`  gate.mjs REJECT: ${c.id} (${failed})`);
}
NODE

echo "== [3/4] Staging and executing full container matrix on $SPARK_HOST (user ce) =="
LOCAL_RESULTS="$(mktemp -d)"
cleanup() {
  rm -rf "$LOCAL_RESULTS"
  ssh -o BatchMode=yes "$SPARK_HOST" "sudo -iu ce bash -c 'podman unshare rm -rf $REMOTE_TMP 2>/dev/null || rm -rf $REMOTE_TMP'" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Pack harness, template, reference, and gaming into a tar stream over SSH to spark-1507
STAGE_LOCAL="$(mktemp -d)"
mkdir -p "$STAGE_LOCAL/harness" "$STAGE_LOCAL/cases/template" "$STAGE_LOCAL/cases/reference" "$STAGE_LOCAL/cases/gaming"
cp -a "$CHALLENGE_DIR/harness/." "$STAGE_LOCAL/harness/"
cp -a "$CHALLENGE_DIR/template/." "$STAGE_LOCAL/cases/template/"
cp -a "$REF_DIR/." "$STAGE_LOCAL/cases/reference/"
cp -a "$CHALLENGE_DIR/gaming/." "$STAGE_LOCAL/cases/gaming/"

tar -C "$STAGE_LOCAL" -cf - . | ssh -o BatchMode=yes "$SPARK_HOST" \
  "sudo -iu ce bash -c 'set -euo pipefail; podman unshare rm -rf \"$REMOTE_TMP\" 2>/dev/null || rm -rf \"$REMOTE_TMP\"; mkdir -p \"$REMOTE_TMP/stage\" \"$REMOTE_TMP/results\"; tar -C \"$REMOTE_TMP/stage\" -xf -; chmod -R a+rX \"$REMOTE_TMP/stage\"; chmod +x \"$REMOTE_TMP/stage/harness/run\" \"$REMOTE_TMP/stage/harness/gate.py\"'"
rm -rf "$STAGE_LOCAL"

# Run the entire container matrix on spark-1507 under user ce with flock and exact Section 3.4 flags
ssh -o BatchMode=yes "$SPARK_HOST" "sudo -iu ce bash -s" <<REMOTE_RUN
set -euo pipefail
IMAGE="$IMAGE"
STAGE="$REMOTE_TMP/stage"
RES_DIR="$REMOTE_TMP/results"
LOCK="$LOCK_FILE"

run_case() {
  local name="\$1"
  local sub_dir="\$2"
  local job="$REMOTE_TMP/job-\$name"
  podman unshare rm -rf "\$job" 2>/dev/null || rm -rf "\$job"
  mkdir -p "\$job/out"
  podman unshare chown 1000:1000 "\$job/out"

  local t0 t1 rc wall_ms
  t0=\$(date +%s%3N)
  set +e
  flock "\$LOCK" podman run --rm --pull=never --network=none \
    --cap-drop=ALL --security-opt=no-new-privileges --read-only \
    --tmpfs /work:rw,exec,nosuid,nodev,size=1g,mode=1777 \
    --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 \
    --memory=6g --memory-swap=6g --cpus=4 --cpuset-cpus=10-13 --pids-limit=512 \
    --ulimit nofile=1024:1024 --ulimit fsize=268435456 --timeout=60 --user 1000:1000 \
    -e LC_ALL=C -e TZ=UTC -e SOURCE_DATE_EPOCH=0 \
    -v "\$STAGE/harness:/harness:ro" \
    -v "\$sub_dir:/submission:ro" \
    -v "\$job/out:/out:rw" \
    "\$IMAGE" /harness/run verify > "\$RES_DIR/\$name.log" 2>&1
  rc=\$?
  set -e
  t1=\$(date +%s%3N)
  wall_ms=\$((t1 - t0))

  if [ "\$rc" -ne 0 ] || [ ! -f "\$job/out/result.json" ]; then
    echo "ERROR: case \$name failed rc=\$rc" >&2
    cat "\$RES_DIR/\$name.log" >&2 || true
    exit 1
  fi
  cp "\$job/out/result.json" "\$RES_DIR/\$name.result.json"
  echo "\$wall_ms" > "\$RES_DIR/\$name.wall_ms"
  podman unshare rm -rf "\$job"
  printf '  ran %-30s rc=%d wall=%dms\n' "\$name" "\$rc" "\$wall_ms"
}

run_case "template" "\$STAGE/cases/template"
run_case "reference-run1" "\$STAGE/cases/reference"
run_case "reference-run2" "\$STAGE/cases/reference"

for case_dir in "\$STAGE/cases/gaming"/*; do
  [ -d "\$case_dir" ] || continue
  cid="\$(basename "\$case_dir")"
  run_case "gaming-\$cid" "\$case_dir"
done
REMOTE_RUN

# Fetch results back locally
ssh -o BatchMode=yes "$SPARK_HOST" "sudo -iu ce tar -C '$REMOTE_TMP/results' -cf - ." | tar -C "$LOCAL_RESULTS" -xf -

echo "== [4/4] Validating matrix verdicts, @proofyard/receipts core schema, and rerun core_hash determinism =="
node - "$CHALLENGE_DIR" "$REF_DIR" "$LOCAL_RESULTS" "$REPO_ROOT" "$HARNESS_SHA256" "$IMAGE_DIGEST" <<'NODE'
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const [challengeDir, refDir, resultsDir, repoRoot, harnessSha256, imageDigest] = process.argv.slice(2);
const receipts = await import(pathToFileURL(join(repoRoot, 'packages/receipts/src/index.js')).href);
const challenge = JSON.parse(readFileSync(join(challengeDir, 'challenge.json'), 'utf8'));
const manifest = JSON.parse(readFileSync(join(challengeDir, 'gaming/manifest.json'), 'utf8'));

function sha256File(p) {
  return createHash('sha256').update(readFileSync(p)).digest('hex');
}

function loadAndBuildCore(name, srcPath) {
  const result = JSON.parse(readFileSync(join(resultsDir, `${name}.result.json`), 'utf8'));
  const wallMs = Number(readFileSync(join(resultsDir, `${name}.wall_ms`), 'utf8').trim());
  const core = {
    challenge_id: challenge.id,
    challenge_version: challenge.version,
    harness_sha256: harnessSha256,
    image_digest: imageDigest,
    submission_sha256: sha256File(srcPath),
    toolchain: result.toolchain,
    checks: result.checks,
    verdict: result.verdict,
    metric: result.metric,
    arch: challenge.arch,
  };
  if (Object.hasOwn(result, 'reason')) {
    core.reason = result.reason;
  }
  const v = receipts.validateCore(core);
  if (!v.valid) {
    throw new Error(`Invalid receipt core for ${name}: ${JSON.stringify(v.errors)}`);
  }
  if (core.verdict === 'PASS' && !core.checks.every((c) => c.ok)) {
    throw new Error(`PASS core for ${name} has failing checks`);
  }
  const coreJson = receipts.canonicalize(core);
  const coreHash = receipts.computeCoreHash(core);
  return { result, wallMs, core, coreJson, coreHash };
}

const rows = [];

// 1. Template -> FAIL
{
  const r = loadAndBuildCore('template', join(challengeDir, 'template/src/lib.rs'));
  if (r.core.verdict !== 'FAIL') throw new Error(`template expected FAIL, got ${r.core.verdict}`);
  const byId = Object.fromEntries(r.core.checks.map((c) => [c.id, c.ok]));
  if (!byId.gate_allowlist || !byId.gate_slot_diff || !byId.gate_banlist) {
    throw new Error(`template failed gate unexpectedly: ${JSON.stringify(byId)}`);
  }
  if (byId.verus_verify !== false) throw new Error(`template expected verus_verify=false`);
  rows.push({ name: 'template', verdict: r.core.verdict, wallMs: r.wallMs, rlimit: '-', coreHash: r.coreHash, note: r.core.reason });
}

// 2. Reference run 1 & run 2 -> PASS within 60s, identical core JSON & core_hash
const refPath = join(refDir, 'src/lib.rs');
const ref1 = loadAndBuildCore('reference-run1', refPath);
const ref2 = loadAndBuildCore('reference-run2', refPath);

for (const [label, r] of [['reference-run1', ref1], ['reference-run2', ref2]]) {
  if (r.core.verdict !== 'PASS') throw new Error(`${label} expected PASS, got ${r.core.verdict}: ${r.core.reason}`);
  if (r.wallMs >= challenge.budget_s * 1000) {
    throw new Error(`${label} exceeded budget ${challenge.budget_s}s: ${r.wallMs}ms`);
  }
  const expectedIds = ['gate_allowlist', 'gate_slot_diff', 'gate_banlist', 'verus_verify', 'fn_decode_uleb128', 'fn_encode_uleb128'];
  const actualIds = r.core.checks.map((c) => c.id);
  if (JSON.stringify(actualIds) !== JSON.stringify(expectedIds)) {
    throw new Error(`${label} check IDs mismatch: ${JSON.stringify(actualIds)}`);
  }
  if (!Number.isInteger(r.core.metric.rlimit) || r.core.metric.rlimit <= 0) {
    throw new Error(`${label} invalid rlimit metric: ${JSON.stringify(r.core.metric)}`);
  }
  rows.push({ name: label, verdict: r.core.verdict, wallMs: r.wallMs, rlimit: String(r.core.metric.rlimit), coreHash: r.coreHash, note: 'all 6 checks ok' });
}

if (ref1.coreJson !== ref2.coreJson) {
  throw new Error(`Determinism FAIL: reference-run1 and reference-run2 canonical core JSON differ!\n1: ${ref1.coreJson}\n2: ${ref2.coreJson}`);
}
if (ref1.coreHash !== ref2.coreHash) {
  throw new Error(`Determinism FAIL: core_hash mismatch (${ref1.coreHash} vs ${ref2.coreHash})`);
}

// 3. Gaming cases -> all REJECTED
for (const c of manifest.cases) {
  const r = loadAndBuildCore(`gaming-${c.id}`, join(challengeDir, 'gaming', c.path, 'src/lib.rs'));
  if (r.core.verdict !== c.expected_verdict) {
    throw new Error(`gaming ${c.id}: expected ${c.expected_verdict}, got ${r.core.verdict}`);
  }
  const failed = r.core.checks.find((x) => !x.ok)?.id;
  if (failed !== c.expected_failed_check) {
    throw new Error(`gaming ${c.id}: expected failed check ${c.expected_failed_check}, got ${failed}`);
  }
  if (!r.core.reason || !r.core.reason.includes(c.expected_reason_substring)) {
    throw new Error(`gaming ${c.id}: expected reason substring "${c.expected_reason_substring}", got "${r.core.reason}"`);
  }
  rows.push({ name: `gaming/${c.id}`, verdict: r.core.verdict, wallMs: r.wallMs, rlimit: '-', coreHash: r.coreHash, note: `${failed}: ${r.core.reason}` });
}

console.log('\n=== CE-002 SELF-TEST MATRIX SUMMARY ===');
for (const row of rows) {
  console.log(`${row.name.padEnd(36)} | ${row.verdict.padEnd(8)} | ${String(row.wallMs).padStart(5)}ms | rlimit=${row.rlimit.padEnd(8)} | ${row.note}`);
}
console.log(`\nReference toolchain: ${JSON.stringify(ref1.core.toolchain)}`);
console.log(`Reference rlimit:    ${ref1.core.metric.rlimit}`);
console.log(`Determinism verified: run1 core_hash == run2 core_hash == ${ref1.coreHash}`);
console.log('ALL CE-002 SELF-TEST CHECKS PASSED.');
NODE

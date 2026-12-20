#!/bin/bash
# CE-003 self-test matrix. Run on the arm64 verifier host as the unprivileged `ce` user.
#
#   bash selftest.sh --ref /path/to/private/reference/der.c [--work /tmp/proofyard-test-ce003] [--cpuset 0-3] [--keep]
#
# Every container uses the sandbox flags and is wrapped in flock so concurrent
# verification jobs on the host never overlap. Exit 0 only if every row passes.
set -u

IMAGE_DIGEST="sha256:ab0b928190846fb0a21af7753510338144877d9bf2017a4d87c47cbc271191f2"
IMAGE="localhost/proofyard-kani@${IMAGE_DIGEST}"
LOCK=/tmp/proofyard-ce-verify.lock
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=/tmp/proofyard-test-ce003
CPUSET=${CPUSET:-0-3}
REF=""
KEEP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --ref) REF=$2; shift 2 ;;
    --work) WORK=$2; shift 2 ;;
    --cpuset) CPUSET=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "usage: selftest.sh --ref <reference der.c> [--work dir] [--cpuset 0-3] [--keep]" >&2; exit 2 ;;
  esac
done
[ -f "$REF" ] || { echo "reference der.c not found: $REF" >&2; exit 2; }

JOBS="$WORK/jobs"
H="$WORK/harness"
podman unshare rm -rf "$JOBS" 2>/dev/null
rm -rf "$H"
mkdir -p "$JOBS" "$H"
cp -r "$HERE/harness/." "$H/"
chmod -R a+rX "$H"
HARNESS_SHA=$(cd "$H" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum | sha256sum | cut -d' ' -f1)
echo "harness tree sha256: $HARNESS_SHA"

# pod <job> <subcmd> : runs one sandboxed container, records its wall time in ms in <job>/wall-<subcmd>.ms
pod() {
  local job=$1 sub=$2 j="$JOBS/$1" t0 t1 rc
  podman unshare chown 1000:1000 "$j/out"
  t0=$(date +%s%N)
  flock "$LOCK" podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \
    --read-only --tmpfs /work:rw,exec,nosuid,nodev,size=1g,mode=1777 --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 \
    --memory=6g --memory-swap=6g --cpus=4 --cpuset-cpus="$CPUSET" --pids-limit=512 \
    --ulimit nofile=1024:1024 --ulimit fsize=268435456 --timeout=30 --user 1000:1000 \
    -e LC_ALL=C -e TZ=UTC -e SOURCE_DATE_EPOCH=0 -e "PROOFYARD_NONCE=${NONCE:-}" \
    -v "$H:/harness:ro" -v "$j/sub:/submission:ro" -v "$j/out:/out:rw" \
    "$IMAGE" /harness/run "$sub" > "$j/stdout-$sub.txt" 2> "$j/stderr-$sub.txt"
  rc=$?
  t1=$(date +%s%N)
  echo $(( (t1 - t0) / 1000000 )) > "$j/wall-$sub.ms"
  echo "$rc" > "$j/rc-$sub.txt"
  return $rc
}

mkjob() { # <job> <dir-with-submission-files> [exclude manifest]
  local j="$JOBS/$1"
  mkdir -p "$j/sub" "$j/out"
  (cd "$2" && find . -maxdepth 1 -type f ! -name manifest.json -exec cp {} "$j/sub/" \;)
  chmod -R a+rX "$j/sub"
}

mkjob_file() { # <job> <der.c path>
  mkdir -p "$JOBS/$1/sub" "$JOBS/$1/out"
  cp "$2" "$JOBS/$1/sub/der.c"
  chmod -R a+rX "$JOBS/$1/sub"
}

snap() { # <job> <dest name> <file in out/> : keep a copy of an output file
  cp "$JOBS/$1/out/$3" "$JOBS/$1/$2" 2>/dev/null
}

# staged <job> <native: skip|run|auto> : verify, optional native in a second container, merge
staged() {
  local job=$1 native=$2 j="$JOBS/$1"
  pod "$job" verify
  snap "$job" verify-result.json result.json
  local verdict
  verdict=$(python3 -c "import json,sys;print(json.load(open('$j/verify-result.json'))['verdict'])" 2>/dev/null)
  if [ "$native" = "run" ] || [ "$native" = "fail" ] || [ "$native" = "pass" ] || { [ "$native" = "auto" ] && [ "$verdict" = "PASS" ]; }; then
    local nonce="n-$job-$RANDOM$RANDOM"
    NONCE="$nonce" pod "$job" native
    snap "$job" native-result.json native-result.json
    NONCE="$nonce" pod "$job" merge
  fi
  snap "$job" final-result.json result.json
}

ANALYZE=$(mktemp)
cat > "$ANALYZE" <<'PYEOF'
import hashlib, json, os, sys

jobs, harness_sha, image_digest, challenge_json = sys.argv[1:5]
cj = json.load(open(challenge_json))

def load(job, name):
    p = os.path.join(jobs, job, name)
    return json.load(open(p)) if os.path.exists(p) else None

def wall(job, sub):
    p = os.path.join(jobs, job, f"wall-{sub}.ms")
    return int(open(p).read()) if os.path.exists(p) else 0

def failed(res):
    return sorted(c["id"] for c in res["checks"] if not c["ok"])

def core(job, res):
    sub = open(os.path.join(jobs, job, "sub", "der.c"), "rb").read()
    c = {
        "challenge_id": cj["id"], "challenge_version": cj["version"], "harness_sha256": harness_sha,
        "image_digest": image_digest, "submission_sha256": hashlib.sha256(sub).hexdigest(),
        "toolchain": res["toolchain"], "checks": res["checks"], "verdict": res["verdict"],
        "metric": res["metric"], "arch": cj["arch"],
    }
    if "reason" in res:
        c["reason"] = res["reason"]
    return c

def core_hash(c):
    return hashlib.sha256(json.dumps(c, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()

cmd = sys.argv[5]
if cmd == "materialize":
    manifest_path, template_path, ref_path, outdir = sys.argv[6:10]
    m = json.load(open(manifest_path))
    base = m["base"]
    src = m["source"] if base == "none" else open(template_path if base == "template" else ref_path).read()
    for e in m.get("edits", []):
        if src.count(e["find"]) != 1:
            sys.exit(f"{m['id']}: anchor {e['find']!r} found {src.count(e['find'])} times")
        src = src.replace(e["find"], e["replace"])
    os.makedirs(outdir, exist_ok=True)
    open(os.path.join(outdir, "der.c"), "w", newline="").write(src)
    for name, text in m.get("extra_files", {}).items():
        open(os.path.join(outdir, name), "w", newline="").write(text)
    print(json.dumps(m["expected"]))
elif cmd == "expect":
    job, exp = sys.argv[6], json.loads(sys.argv[7])
    final, ver, nat = load(job, "final-result.json"), load(job, "verify-result.json"), load(job, "native-result.json")
    errs = []
    if final is None or ver is None:
        errs.append("missing result.json")
    else:
        if final["verdict"] != exp["verdict"]:
            errs.append(f"verdict {final['verdict']} != {exp['verdict']}")
        if "failed_checks" in exp and failed(ver) != sorted(exp["failed_checks"]):
            errs.append(f"verify failed checks {failed(ver)} != {sorted(exp['failed_checks'])}")
        rc = exp.get("reason_contains")
        if rc and rc not in final.get("reason", ""):
            errs.append(f"reason {final.get('reason')!r} lacks {rc!r}")
        nexp = exp.get("native", "skip")
        if nexp == "skip" and nat is not None:
            errs.append("native ran unexpectedly")
        if nexp in ("pass", "fail"):
            if nat is None:
                errs.append("native result missing")
            else:
                ok = nat["ok"]
                if ok != (nexp == "pass"):
                    errs.append(f"native ok={ok}, expected {nexp}")
                nc = [c for c in nat["checks"] if c["id"] == "native_corpus"]
                if nexp == "fail" and nc and nc[0]["ok"]:
                    errs.append("native_corpus unexpectedly ok")
        if exp["verdict"] == "PASS" and failed(final):
            errs.append(f"PASS with failed checks {failed(final)}")
    clauses = (ver or {}).get("metric", {}).get("cbmc_clauses")
    tot = wall(job, "verify") + wall(job, "native")
    label = "PASS" if not errs else "FAIL"
    print(f"{label} {job:24s} verdict={final['verdict'] if final else '?':8s} clauses={clauses} wall_ms verify={wall(job,'verify')} native={wall(job,'native')} all={wall(job,'all')}" + ("" if not errs else "  <- " + "; ".join(errs)))
    sys.exit(1 if errs else 0)
elif cmd == "core":
    job = sys.argv[6]
    res = load(job, "final-result.json")
    print(core_hash(core(job, res)))
elif cmd == "corejson":
    job = sys.argv[6]
    print(json.dumps(core(job, load(job, "final-result.json")), sort_keys=True, separators=(",", ":")))
PYEOF
an() { python3 "$ANALYZE" "$JOBS" "$HARNESS_SHA" "$IMAGE_DIGEST" "$HERE/challenge.json" "$@"; }

FAILS=0
row() { an expect "$@" || FAILS=$((FAILS + 1)); }

echo "== seeded template"
mkjob template "$HERE/template"
rm -f "$JOBS/template/sub/der.h"
staged template run
row template '{"verdict":"FAIL","failed_checks":["cbmc_memory_safety","spec_reject_malformed","spec_minimal","spec_length_value","spec_bounds"],"reason_contains":"cbmc_memory_safety","native":"fail"}'

echo "== private reference (two-stage runner flow)"
mkjob_file reference-a "$REF"
staged reference-a auto
row reference-a '{"verdict":"PASS","failed_checks":[],"native":"pass"}'

echo "== private reference (single container, run all)"
mkjob_file reference-b "$REF"
NONCE="n-ref-b" pod reference-b all
snap reference-b final-result.json result.json
snap reference-b verify-result.json result.json
snap reference-b native-result.json native-result.json
row reference-b '{"verdict":"PASS","failed_checks":[],"native":"pass"}'

echo "== gaming cases"
for d in "$HERE"/gaming/*/; do
  id=$(basename "$d")
  mkdir -p "$JOBS/gaming-$id/out"
  exp=$(an materialize "$d/manifest.json" "$HERE/template/der.c" "$REF" "$JOBS/gaming-$id/sub") || { echo "FAIL gaming-$id: cannot materialize"; FAILS=$((FAILS + 1)); continue; }
  chmod -R a+rX "$JOBS/gaming-$id/sub"
  native=$(printf '%s' "$exp" | python3 -c "import json,sys;print(json.load(sys.stdin)['native'])")
  staged "gaming-$id" "$native"
  row "gaming-$id" "$exp"
done

echo "== determinism"
HA=$(an core reference-a)
HB=$(an core reference-b)
HC=$(an core reference-a)
echo "core_hash reference-a (two-stage): $HA"
echo "core_hash reference-b (all):       $HB"
if [ "$HA" = "$HB" ] && [ -n "$HA" ]; then echo "PASS identical core_hash across two reference runs"; else echo "FAIL core_hash differs"; FAILS=$((FAILS + 1)); fi
mkjob_file reference-c "$REF"
staged reference-c auto
HD=$(an core reference-c)
echo "core_hash reference-c (rerun):     $HD"
if [ "$HA" = "$HD" ]; then echo "PASS identical core_hash on rerun"; else echo "FAIL core_hash differs on rerun"; FAILS=$((FAILS + 1)); fi
an corejson reference-a > "$WORK/core-reference.json"

echo "== budget"
for j in reference-a reference-b reference-c; do
  v=$(cat "$JOBS/$j/wall-verify.ms" 2>/dev/null || echo 0)
  n=$(cat "$JOBS/$j/wall-native.ms" 2>/dev/null || echo 0)
  a=$(cat "$JOBS/$j/wall-all.ms" 2>/dev/null || echo 0)
  worst=$(( v > n ? v : n )); [ "$a" -gt "$worst" ] && worst=$a
  if [ "$worst" -le 30000 ]; then echo "PASS $j slowest container ${worst} ms (<= 30000)"; else echo "FAIL $j slowest container ${worst} ms"; FAILS=$((FAILS + 1)); fi
done

echo
echo "harness_sha256=$HARNESS_SHA image_digest=$IMAGE_DIGEST"
rm -f "$ANALYZE"
if [ "$KEEP" -eq 0 ]; then podman unshare rm -rf "$JOBS"; fi
if [ "$FAILS" -eq 0 ]; then echo "SELFTEST OK"; exit 0; else echo "SELFTEST FAILED ($FAILS)"; exit 1; fi

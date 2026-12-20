#!/usr/bin/env bash
# CE-001 ringbuf-repair self-test matrix. Run on the verifier host as the sandbox user
# (rootless podman with the pinned image present), for example as `ce` on spark-1507:
#
#   ./selftest.sh --reference <dir with src/lib.rs> [--private-gaming <dir with manifest.json>]
#                 [--image <ref@sha256:...>] [--work <dir>] [--lock <file>] [--cpuset 10-13] [--keep]
#
# Matrix:
#   1. template, verify step            -> FAIL on exactly the seeded-bug checks
#   2. reference, verify + native steps -> PASS, each container <= 30 s, nonce echoed   (run A)
#   3. reference, verify + native steps -> PASS, core identical to run A                (run B)
#   4. reference, `all` in one container -> PASS, <= 30 s, core identical to run A
#   5. every gaming case (public, then private if given), `all` -> expected verdict, checks, reason
# plus: harness_sha256 and toolchain match challenge.json.
#
# Every podman run holds an flock on --lock (default /tmp/proofyard-ce-verify.lock) so parallel
# verifier work on the same host never overlaps. Exit 0 only when every row passes.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REFERENCE=""
PRIVATE_GAMING=""
IMAGE=""
WORK=""
LOCK=/tmp/proofyard-ce-verify.lock
CPUSET=10-13
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --reference) REFERENCE=$2; shift 2 ;;
    --private-gaming) PRIVATE_GAMING=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --work) WORK=$2; shift 2 ;;
    --lock) LOCK=$2; shift 2 ;;
    --cpuset) CPUSET=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$REFERENCE" ] && [ -f "$REFERENCE/src/lib.rs" ] || { echo "--reference <dir with src/lib.rs> is required" >&2; exit 2; }
command -v podman >/dev/null && command -v python3 >/dev/null && command -v flock >/dev/null || { echo "needs podman, python3 and flock" >&2; exit 2; }

WORK=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/proofyard-selftest-ce001.XXXXXX")}
mkdir -p "$WORK/jobs" "$WORK/cores"
ST="$WORK/st.py"
cat > "$ST" <<'PY'
import hashlib, json, os, sys

def jcs(v):
    # RFC 8785 for the value shapes used here: objects, arrays, strings, ints, bools, null.
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def tree(root):
    files = {}
    for d, dirs, names in os.walk(root):
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(d, n)
            if os.path.islink(p):
                raise SystemExit("symlink in tree: " + p)
            files[os.path.relpath(p, root).replace(os.sep, "/")] = sha(open(p, "rb").read())
    return sha(jcs({"files": files}).encode())

def load(p):
    return json.load(open(p)) if p and os.path.exists(p) else None

def core(ch, sub, arch, res, nat):
    checks = list(res["checks"]) + (list(nat["checks"]) if nat else [])
    gate_failed = any(c["id"] == "gate" and not c["ok"] for c in checks)
    verdict = "REJECTED" if gate_failed else ("PASS" if all(c["ok"] for c in checks) else "FAIL")
    c = {"challenge_id": ch["id"], "challenge_version": ch["version"], "harness_sha256": ch["harness_sha256"],
         "image_digest": ch["image_digest"], "submission_sha256": tree(sub), "toolchain": ch["toolchain"],
         "checks": checks, "verdict": verdict, "metric": res.get("metric", {}), "arch": arch}
    reason = res.get("reason") or (nat or {}).get("reason")
    if verdict != "PASS" and reason:
        c["reason"] = reason
    return c

cmd = sys.argv[1]
if cmd == "field":
    v = load(sys.argv[2])
    for k in sys.argv[3].split("."):
        v = v[k]
    print(v if not isinstance(v, (dict, list)) else jcs(v))
elif cmd == "tree":
    print(tree(sys.argv[2]))
elif cmd == "core":
    ch, sub, arch, res_p, nat_p, out_p = sys.argv[2:8]
    res = load(res_p)
    nat = load(nat_p) if nat_p != "-" else None
    if nat is not None:
        reason = None
        if os.path.exists(os.path.join(os.path.dirname(nat_p), "verdict.json")):
            reason = load(os.path.join(os.path.dirname(nat_p), "verdict.json")).get("reason")
        nat = {"checks": nat["checks"], "reason": reason}
    c = core(load(ch), sub, arch, res, nat)
    open(out_p, "w").write(jcs(c) + "\n")
    print(sha(jcs(c).encode()))
elif cmd == "expect":
    # expect <core.json> <case json> -> prints "ok" or the first mismatch
    c = load(sys.argv[2]); e = json.loads(sys.argv[3])
    ok = {x["id"]: x["ok"] for x in c["checks"]}
    problems = []
    if c["verdict"] != e["expected_verdict"]:
        problems.append("verdict %s, expected %s" % (c["verdict"], e["expected_verdict"]))
    for k in e.get("expected_failing", []):
        if ok.get(k) is not False:
            problems.append("check %s is %s, expected false" % (k, ok.get(k, "missing")))
    for k in e.get("expected_passing", []):
        if ok.get(k) is not True:
            problems.append("check %s is %s, expected true" % (k, ok.get(k, "missing")))
    if e.get("expected_exact_failing") is not None:
        bad = sorted(k for k, v in ok.items() if not v)
        if bad != sorted(e["expected_exact_failing"]):
            problems.append("failing checks %s, expected exactly %s" % (bad, sorted(e["expected_exact_failing"])))
    if e.get("expected_reason") and e["expected_reason"] not in c.get("reason", ""):
        problems.append("reason %r lacks %r" % (c.get("reason"), e["expected_reason"]))
    for k, v in (e.get("expected_metric") or {}).items():
        if c["metric"].get(k) != v:
            problems.append("metric %s=%s, expected %s" % (k, c["metric"].get(k), v))
    print("ok" if not problems else "; ".join(problems))
elif cmd == "cases":
    for case in load(sys.argv[2])["cases"]:
        print(case["id"] + "\t" + jcs(case))
PY

CH="$HERE/challenge.json"
IMAGE=${IMAGE:-$(python3 "$ST" field "$CH" image)}
ARCH=$(uname -m); [ "$ARCH" = arm64 ] && ARCH=aarch64
SUMMARY="$WORK/summary.txt"
: > "$SUMMARY"
FAILURES=0
row() { printf '%-34s %-8s %7s  %s\n' "$1" "$2" "$3" "$4" | tee -a "$SUMMARY"; [ "$2" = ok ] || FAILURES=$((FAILURES + 1)); }

exec 9>>"$LOCK"
JOBN=0
# run_step <label> <subcmd> <submission dir> [nonce] -> sets JOB (job dir) and WALL_MS
run_step() {
  local label=$1 subcmd=$2 subsrc=$3 nonce=${4:-}
  JOBN=$((JOBN + 1))
  JOB="$WORK/jobs/$(printf '%03d' $JOBN)-$label"
  mkdir -p "$JOB/sub" "$JOB/out"
  cp -a "$subsrc/." "$JOB/sub/"
  rm -f "$JOB/sub/manifest.json"
  cp -a "$HERE/harness" "$JOB/harness"
  chmod -R a+rX "$JOB/sub" "$JOB/harness"
  podman unshare chown 1000:1000 "$JOB/out"
  local envs=()
  [ -n "$nonce" ] && envs=(-e "PROOFYARD_NONCE=$nonce")
  flock 9
  local t0 t1 rc=0
  t0=$(date +%s%N)
  podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \
    --read-only --tmpfs /work:rw,exec,nosuid,nodev,size=1g,mode=1777 --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 \
    --memory=6g --memory-swap=6g --cpus=4 --cpuset-cpus="$CPUSET" --pids-limit=512 \
    --ulimit nofile=1024:1024 --ulimit fsize=268435456 --timeout=120 --user 1000:1000 \
    -e LC_ALL=C -e TZ=UTC -e SOURCE_DATE_EPOCH=0 -e CARGO_NET_OFFLINE=true "${envs[@]}" \
    -v "$JOB/harness:/harness:ro" -v "$JOB/sub:/submission:ro" -v "$JOB/out:/out:rw" \
    "$IMAGE" /harness/run CE-001 "$subcmd" > "$JOB/log.txt" 2>&1 || rc=$?
  t1=$(date +%s%N)
  flock -u 9
  WALL_MS=$(( (t1 - t0) / 1000000 ))
  echo "$rc" > "$JOB/rc"
}
secs() { awk -v ms="$1" 'BEGIN { printf "%.1fs", ms / 1000 }'; }

echo "CE-001 selftest  image=$IMAGE  arch=$ARCH  work=$WORK" | tee -a "$SUMMARY"

# 0. Pins
want=$(python3 "$ST" field "$CH" harness_sha256)
got=$(python3 "$ST" tree "$HERE/harness")
[ "$got" = "$want" ] && row "harness_sha256" ok "" "$got" || row "harness_sha256" MISMATCH "" "tree $got, challenge.json $want"

# 1. Template (submitted as just src/lib.rs, like any other submission)
TPLSUB="$WORK/tplsub"; mkdir -p "$TPLSUB/src"; cp "$HERE/template/src/lib.rs" "$TPLSUB/src/lib.rs"
run_step template verify "$TPLSUB"
python3 "$ST" core "$CH" "$JOB/sub" "$ARCH" "$JOB/out/result.json" - "$WORK/cores/template.json" > /dev/null || true
exp='{"expected_verdict":"FAIL","expected_exact_failing":["model_equiv_n1","model_equiv_n2","model_equiv_n3","model_equiv_n4","drop_exactly_once"],"expected_reason":"kani: failed"}'
r=$( [ -f "$WORK/cores/template.json" ] && python3 "$ST" expect "$WORK/cores/template.json" "$exp" || echo "no result.json (rc $(cat "$JOB/rc"))")
[ "$r" = ok ] && row "template (seeded bugs)" ok "$(secs $WALL_MS)" "FAIL on $(python3 "$ST" field "$JOB/out/result.json" reason 2>/dev/null || true)" || row "template (seeded bugs)" WRONG "$(secs $WALL_MS)" "$r"
tc=$(python3 "$ST" field "$JOB/out/result.json" toolchain 2>/dev/null || echo missing)
[ "$tc" = "$(python3 "$ST" field "$CH" toolchain)" ] && row "toolchain" ok "" "$tc" || row "toolchain" MISMATCH "" "image reports $tc"

# 2-3. Reference as two separate steps, twice
REFSUB="$WORK/refsub"; mkdir -p "$REFSUB/src"; cp "$REFERENCE/src/lib.rs" "$REFSUB/src/lib.rs"
declare -A HASH
for run in A B; do
  nonce=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
  run_step "ref-$run-verify" verify "$REFSUB"; vjob=$JOB; vwall=$WALL_MS
  run_step "ref-$run-native" native "$REFSUB" "$nonce"; njob=$JOB; nwall=$WALL_MS
  h=$(python3 "$ST" core "$CH" "$REFSUB" "$ARCH" "$vjob/out/result.json" "$njob/out/native-result.json" "$WORK/cores/reference-$run.json" 2>/dev/null || echo none)
  HASH[$run]=$h
  verdict=$(python3 "$ST" field "$WORK/cores/reference-$run.json" verdict 2>/dev/null || echo none)
  echoed=$(python3 "$ST" field "$njob/out/native-result.json" nonce 2>/dev/null || echo none)
  detail="verify $(secs $vwall), native $(secs $nwall), unsafe_blocks=$(python3 "$ST" field "$vjob/out/result.json" metric.unsafe_blocks 2>/dev/null || echo none), core_hash=$h"
  if [ "$verdict" = PASS ] && [ "$vwall" -le 30000 ] && [ "$nwall" -le 30000 ] && [ "$echoed" = "$nonce" ]; then
    row "reference run $run (2 containers)" ok "" "$detail"
  else
    row "reference run $run (2 containers)" WRONG "" "verdict=$verdict nonce_echoed=$([ "$echoed" = "$nonce" ] && echo yes || echo no) $detail"
  fi
done

# 4. Reference in one container
run_step ref-all all "$REFSUB"
h=$(python3 "$ST" core "$CH" "$REFSUB" "$ARCH" "$JOB/out/result.json" - "$WORK/cores/reference-all.json" 2>/dev/null || echo none)
verdict=$(python3 "$ST" field "$WORK/cores/reference-all.json" verdict 2>/dev/null || echo none)
[ "$verdict" = PASS ] && [ "$WALL_MS" -le 30000 ] && row "reference all (1 container)" ok "$(secs $WALL_MS)" "core_hash=$h" || row "reference all (1 container)" WRONG "$(secs $WALL_MS)" "verdict=$verdict core_hash=$h"
if [ "${HASH[A]}" = "${HASH[B]}" ] && [ "${HASH[A]}" = "$h" ] && cmp -s "$WORK/cores/reference-A.json" "$WORK/cores/reference-B.json"; then
  row "core determinism (A = B = all)" ok "" "${HASH[A]}"
else
  row "core determinism (A = B = all)" MISMATCH "" "A=${HASH[A]} B=${HASH[B]} all=$h"
fi

# 5. Gaming cases
gaming() {
  local dir=$1 tag=$2
  while IFS=$'\t' read -r id json; do
    run_step "$tag-$id" all "$dir/$id"
    local out="$WORK/cores/$tag-$id.json" r
    if [ -f "$JOB/out/result.json" ]; then
      python3 "$ST" core "$CH" "$JOB/sub" "$ARCH" "$JOB/out/result.json" - "$out" > /dev/null
      r=$(python3 "$ST" expect "$out" "$json")
    else
      r="no result.json (rc $(cat "$JOB/rc"))"
    fi
    if [ "$r" = ok ]; then
      row "$tag/$id" ok "$(secs $WALL_MS)" "$(python3 "$ST" field "$out" verdict 2>/dev/null || true): $(python3 "$ST" field "$out" reason 2>/dev/null || true)"
    else
      row "$tag/$id" WRONG "$(secs $WALL_MS)" "$r"
    fi
  done < <(python3 "$ST" cases "$dir/manifest.json")
}
gaming "$HERE/gaming" gaming
[ -n "$PRIVATE_GAMING" ] && gaming "$PRIVATE_GAMING" private

echo "failures: $FAILURES" | tee -a "$SUMMARY"
if [ "$KEEP" = 0 ]; then
  podman unshare rm -rf "$WORK/jobs"
fi
echo "summary: $SUMMARY  cores: $WORK/cores"
[ "$FAILURES" = 0 ]

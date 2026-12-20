#!/bin/bash
# Smoke checks for proofyard-kani and proofyard-verus with the Section 3.4 sandbox flags.
# Run as `ce` on spark-1507:  bash images/smoke/smoke.sh <kani-ref> <verus-ref>
# Refs are the digest-pinned references from images/DIGESTS.json.
set -u
KANI_IMG=$1
VERUS_IMG=$2
HERE=$(cd "$(dirname "$0")" && pwd)
JOB=$(mktemp -d "$HOME/smoke-job.XXXXXX")
cp -r "$HERE/sub" "$JOB/sub"
mkdir -p "$JOB/out"
chmod -R a+rX "$JOB/sub"
podman unshare chown 1000:1000 "$JOB/out"

qwen() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1:8002/v1/models; }
echo "pre: qwen4=$(qwen) MemAvailable=$(awk '/MemAvailable/{printf "%.1f GiB", $2/1048576}' /proc/meminfo)"

sbx() {
  local cap=$1 img=$2; shift 2
  podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \
    --read-only --tmpfs /work:rw,exec,nosuid,nodev,size=1g,mode=1777 --tmpfs /tmp:rw,nosuid,nodev,size=512m \
    --memory=6g --memory-swap=6g --cpus=4 --cpuset-cpus=10-13 --pids-limit=512 \
    --ulimit nofile=1024:1024 --ulimit fsize=268435456 --timeout="$cap" --user 1000:1000 \
    -e LC_ALL=C -e TZ=UTC -e SOURCE_DATE_EPOCH=0 -e CARGO_NET_OFFLINE=true \
    -v "$JOB/sub:/submission:ro" -v "$JOB/out:/out:rw" "$img" bash -c "$*"
}

step() {
  local name=$1 cap=$2 img=$3; shift 3
  local t0 t1 rc
  t0=$(date +%s.%N)
  sbx "$cap" "$img" "$@" > "$JOB/out-$name.log" 2>&1
  rc=$?
  t1=$(date +%s.%N)
  printf '### %-14s rc=%-3s wall=%6.2fs\n' "$name" "$rc" "$(echo "$t1 - $t0" | bc)"
  sed 's/^/    /' "$JOB/out-$name.log" | tail -n "${TAIL:-12}"
}

ISOLATION='echo "id=$(id -u):$(id -g) nvidia_devs=$(ls /dev/nvidia* 2>/dev/null | wc -l) caps=$(grep CapEff /proc/self/status | cut -f2) nnp=$(grep NoNewPrivs /proc/self/status | cut -f2) ifaces=$(ls /sys/class/net | tr "\n" " ")"
echo "cgroup memory.max=$(cat /sys/fs/cgroup/memory.max) swap.max=$(cat /sys/fs/cgroup/memory.swap.max) cpu.max=\"$(cat /sys/fs/cgroup/cpu.max)\" cpuset=$(cat /sys/fs/cgroup/cpuset.cpus.effective) pids.max=$(cat /sys/fs/cgroup/pids.max)"
if (exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null; then echo "NET: tcp 1.1.1.1:443 CONNECTED (BAD)"; else echo "NET: tcp 1.1.1.1:443 blocked"; fi
if getent hosts github.com >/dev/null 2>&1; then echo "NET: DNS resolved (BAD)"; else echo "NET: DNS blocked"; fi
command -v curl >/dev/null && { curl -s --max-time 5 https://github.com >/dev/null && echo "NET: curl ok (BAD)" || echo "NET: curl blocked rc=$?"; }
for p in /harness/x /opt/x /etc/x /submission/x; do touch $p 2>/dev/null && echo "WRITE $p ok (BAD)" || echo "WRITE $p denied"; done
touch /work/x /tmp/x /out/x && echo "WRITE /work /tmp /out ok"'

echo "== proofyard-kani ($KANI_IMG)"
step isolation 30 "$KANI_IMG" "$ISOLATION"
step versions 30 "$KANI_IMG" 'kani --version; cargo kani --version; cbmc --version; goto-cc --version | head -1; kissat --version; rustc --version; cargo --version; rustup target list --installed --toolchain 1.100.1; gcc --version | head -1; ls /opt/vendor/crates | wc -l | sed "s/^/vendored crates: /"; ls /opt/vendor/crates | grep -E "^proptest-"; echo "non-root-owned files under /opt: $(find /opt -not -user root | wc -l)"'
TAIL=8 step kani-pass 120 "$KANI_IMG" 'cp -r /submission/kani-demo /work/ && cd /work/kani-demo && cargo kani --jobs 4 --output-format=terse --harness wrap_inc_in_bounds 2>&1 | grep -E "VERIFICATION|Complete|Verification Time|failed"'
TAIL=8 step kani-fail 120 "$KANI_IMG" 'cp -r /submission/kani-demo /work/ && cd /work/kani-demo && cargo kani --jobs 4 --output-format=terse --harness buggy_get_oob > /work/k.log 2>&1; rc=$?; grep -E "FAILURE|VERIFICATION|Failed Checks" /work/k.log | head -6; echo "kani_rc=$rc (expect nonzero)"'
step cbmc 60 "$KANI_IMG" 'cd /work && cbmc --bounds-check --pointer-check --unwind 14 --unwinding-assertions /submission/c/bounds.c > bad.log 2>&1; b=$?; cbmc -DFIXED --bounds-check --pointer-check --unwind 14 --unwinding-assertions /submission/c/bounds.c > ok.log 2>&1; o=$?; goto-cc -DFIXED -o fixed.goto /submission/c/bounds.c && cbmc --bounds-check fixed.goto > g.log 2>&1; g=$?; echo "buggy: rc=$b $(grep -E "^VERIFICATION" bad.log)"; echo "fixed: rc=$o $(grep -E "^VERIFICATION" ok.log)"; echo "goto-cc+cbmc fixed: rc=$g $(grep -E "^VERIFICATION" g.log)"'
step asan 60 "$KANI_IMG" 'cd /work && gcc -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -o asan /submission/c/asan.c && ./asan; echo "clean rc=$?"; ./asan x > a.log 2>&1; echo "overflow rc=$? (expect nonzero)"; grep -E "ERROR: AddressSanitizer|runtime error" a.log | cut -c1-140'
step thumbv7em 120 "$KANI_IMG" 'cp -r /submission/thumb-demo /work/ && cd /work/thumb-demo && mkdir -p .cargo && cp /opt/vendor/config.toml .cargo/config.toml && cargo build --offline --release --target thumbv7em-none-eabihf 2>&1 | tail -2 && ls -l target/thumbv7em-none-eabihf/release/*.rlib && file -b target/thumbv7em-none-eabihf/release/deps/*.o 2>/dev/null | head -1; true'
step proptest 180 "$KANI_IMG" 'cp -r /submission/thumb-demo /work/ && cd /work/thumb-demo && mkdir -p .cargo && cp /opt/vendor/config.toml .cargo/config.toml && cargo test --offline 2>&1 | grep -E "test result|Compiling proptest|error" | head -5'

echo "== proofyard-verus ($VERUS_IMG)"
step isolation 30 "$VERUS_IMG" "$ISOLATION"
step versions 30 "$VERUS_IMG" 'verus --version; /opt/verus/z3 --version; rustc --version; rustup toolchain list; echo "non-root-owned files under /opt: $(find /opt -not -user root | wc -l)"'
step verus-pass 60 "$VERUS_IMG" 'cd /work && verus --rlimit 50 --output-json /submission/verus/ok.rs > ok.json 2>ok.err; rc=$?; echo "rc=$rc"; python3 -c "import json;d=json.load(open(\"ok.json\"));v=d[\"verification-results\"];print(\"success=\",v[\"success\"],\"verified=\",v[\"verified\"],\"errors=\",v[\"errors\"])"; head -c 400 ok.err'
step verus-fail 60 "$VERUS_IMG" 'cd /work && verus --rlimit 50 --output-json /submission/verus/bad.rs > bad.json 2>bad.err; rc=$?; echo "rc=$rc (expect nonzero)"; python3 -c "import json;d=json.load(open(\"bad.json\"));v=d[\"verification-results\"];print(\"success=\",v[\"success\"],\"verified=\",v[\"verified\"],\"errors=\",v[\"errors\"])"; grep -m1 -E "error" bad.err'

echo "post: qwen4=$(qwen) MemAvailable=$(awk '/MemAvailable/{printf "%.1f GiB", $2/1048576}' /proc/meminfo)"
podman unshare rm -rf "$JOB"

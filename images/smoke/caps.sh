#!/bin/bash
# Confirms the memory, pids and timeout caps trigger under the sandbox flags. Run as `ce`.
set -u
IMG=$1
CPUSET=${CPUSET:-0-3}
run() {
  local cap=$1; shift
  podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \
    --read-only --tmpfs /work:rw,exec,nosuid,nodev,size=1g,mode=1777 --tmpfs /tmp:rw,nosuid,nodev,size=512m \
    --memory=6g --memory-swap=6g --cpus=4 --cpuset-cpus="$CPUSET" --pids-limit=512 \
    --ulimit nofile=1024:1024 --ulimit fsize=268435456 --timeout="$cap" --user 1000:1000 "$IMG" bash -c "$*"
}
t0=$(date +%s.%N); run 60 'python3 -c "b=[]
while True: b.append(bytearray(256<<20))"' >/dev/null 2>&1; rc=$?
printf 'memory  (alloc until 6g)    rc=%s wall=%.2fs (137 = OOM-killed)\n' "$rc" "$(echo "$(date +%s.%N) - $t0" | bc)"
t0=$(date +%s.%N); out=$(run 60 'n=0; for i in $(seq 1 700); do sleep 30 & [ $? -eq 0 ] && n=$((n+1)); done 2>/dev/null; echo spawned=$n' 2>/dev/null); rc=$?
printf 'pids    (700 sleeps)        rc=%s wall=%.2fs %s (cap 512)\n' "$rc" "$(echo "$(date +%s.%N) - $t0" | bc)" "$out"
t0=$(date +%s.%N); run 3 'sleep 30' >/dev/null 2>&1; rc=$?
printf 'timeout (--timeout=3)       rc=%s wall=%.2fs\n' "$rc" "$(echo "$(date +%s.%N) - $t0" | bc)"
t0=$(date +%s.%N); out=$(run 30 'head -c 300M /dev/zero > /work/big; echo rc=$? size=$(stat -c %s /work/big)' 2>&1); rc=$?
printf 'fsize   (write 300M)        %s (cap 268435456)\n' "$(echo "$out" | tail -1)"

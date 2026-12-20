#!/bin/bash
# Builds proofyard-verus and proofyard-kani as the unprivileged runner user (e.g. `ce`) on linux/arm64.
# Fetches and SHA-256-checks the pinned release artifacts into each build context first.
# Optionally launch detached under the user systemd manager so an SSH drop does not kill the build:
#   systemd-run --user --unit=proofyard-build --collect -p MemoryMax=7G -p MemorySwapMax=0 \
#     -p AllowedCPUs=0-3 -p CPUQuota=400% -p Nice=19 -p IOWeight=20 "$PWD/images/build.sh"
# Override resource flags via BUILD_CPUS (default 0-3), BUILD_MEMORY (default 6g), and
# BUILD_PULL (default missing; FROM lines are pinned by sha256 digest).
# The resulting digests must be recorded in deploy/runner/images.json and challenges/*/challenge.json.
set -u
cd "$(dirname "$0")" || exit 1
LOG_DIR=${LOG_DIR:-$HOME/build/logs}
BUILD_CPUS=${BUILD_CPUS:-0-3}
BUILD_MEMORY=${BUILD_MEMORY:-6g}
BUILD_PULL=${BUILD_PULL:-missing}
mkdir -p "$LOG_DIR"

fetch() {
  local dir=$1 url=$2 sha=$3 file
  file="$dir/$(basename "$url")"
  [ -f "$file" ] || curl -fsSL -o "$file" "$url" || return 1
  echo "$sha  $file" | sha256sum -c - || return 1
}

fetch kani https://github.com/model-checking/kani/releases/download/kani-0.68.0/kani-0.68.0-aarch64-unknown-linux-gnu.tar.gz \
  0042d2688bf1550270def4a79c96aaeea138631818cb4ab5480120f2d51a942c || exit 1
fetch verus https://github.com/verus-lang/verus/releases/download/release/0.2026.12.13.c2ee748/verus-0.2026.12.13.c2ee748-arm64-linux.zip \
  5911851bd2a2083bf4072359f14d06c57f92c31ab17237f6e75506f3d4dfc5ac || exit 1

for name in verus kani; do
  log="$LOG_DIR/$name.log"
  start=$(date +%s)
  ( cd "$name" && nice -n 19 taskset -c "$BUILD_CPUS" podman build --pull="$BUILD_PULL" \
      --cpuset-cpus="$BUILD_CPUS" --memory="$BUILD_MEMORY" \
      -t "localhost/proofyard-$name:0.1.0" . ) > "$log" 2>&1
  rc=$?
  echo "EXIT=$rc SECONDS=$(( $(date +%s) - start ))" >> "$log"
  [ "$rc" -eq 0 ] || exit "$rc"
  podman image inspect "localhost/proofyard-$name:0.1.0" --format "$name {{.Digest}} {{.Size}}"
done

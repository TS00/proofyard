#!/bin/bash
# Builds proofyard-verus and proofyard-kani as the unprivileged `ce` user on spark-1507.
# Fetches and SHA-256-checks the pinned release artifacts into each build context first.
# Launch detached, pinned to the efficiency cores, so an SSH drop does not kill the build:
#   systemd-run --user --unit=proofyard-build --collect -p MemoryMax=12G -p MemorySwapMax=0 \
#     -p AllowedCPUs=10-14 -p CPUQuota=500% -p Nice=19 -p IOWeight=20 "$PWD/images/build.sh"
# The resulting digests must be recorded in images/DIGESTS.json; a rebuild yields new digests.
set -u
cd "$(dirname "$0")"
LOG_DIR=${LOG_DIR:-$HOME/build/logs}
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
  ( cd "$name" && nice -n 19 taskset -c 10-14 podman build --pull=never --cpuset-cpus=10-14 --memory=12g \
      -t "localhost/proofyard-$name:0.1.0" . ) > "$log" 2>&1
  rc=$?
  echo "EXIT=$rc SECONDS=$(( $(date +%s) - start ))" >> "$log"
  [ "$rc" -eq 0 ] || exit "$rc"
  podman image inspect "localhost/proofyard-$name:0.1.0" --format "$name {{.Digest}} {{.Size}}"
done

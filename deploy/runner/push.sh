#!/usr/bin/env bash
# Installs the Proofyard verifier runner for the target unprivileged user (e.g. ce) without root:
#
#   bash deploy/runner/push.sh ce@<runner-host>
#
#   1. Node 22 under ~/.local/opt (tarball pinned by SHA-256, verified here and on the target)
#   2. HEAD of packages/runner, packages/receipts, challenges/ and deploy/runner as
#      ~/.local/opt/proofyard-runner/releases/<sha>.<rand>, with an atomic `current` symlink
#   3. the Ed25519 signing key, generated on the target if absent; the private key never leaves it
#      and only the public key is printed here
#   4. the HMAC secret, only when HMAC_SECRET_FILE is set, sent over ssh stdin (never argv)
#   5. the private reference solutions (REFS_REPO, HEAD of its challenges/) into ~/proofyard-refs
#   6. `proofyard-runner check` and `selftest --quick` on the new release before it goes live, then
#      the user unit with Linger, restarted, and rolled back if it does not stay active
#
# Environment:
#   HMAC_SECRET_FILE  local 0600 file with the runner secret shared with the web server
#   REFS_REPO         private refs checkout (default: ../proofyard-refs next to this repo)
#   SELFTEST          quick (default), full or 0
#   DRY_RUN=1         print the plan and the remote script, touch nothing
#
# Values interpolated into remote commands are fixed names or validated hex, so client-side
# expansion is intended.
# shellcheck disable=SC2029
set -euo pipefail

TARGET=${1:-}
if [[ -z "$TARGET" || "$TARGET" == -* ]]; then
  echo "usage: bash deploy/runner/push.sh <user@host>" >&2
  exit 2
fi

NODE_VERSION=22.23.2
node_sha256() {
  case "$1" in
    arm64) echo fff4078c5def658577f92c88db7db3bc0072924bfb93fe52c1e744a54e94abb8 ;;
    x64) echo d60acfe00a2932254bb0ad20e01b0d74397a0875595de719654b214f4b03f307 ;;
  esac
}

REPO=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
REFS_REPO=${REFS_REPO:-$(dirname "$REPO")/proofyard-refs}
HMAC_SECRET_FILE=${HMAC_SECRET_FILE:-}
SELFTEST=${SELFTEST:-quick}
DRY_RUN=${DRY_RUN:-0}
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/proofyard
SHIP=(packages/runner packages/receipts challenges deploy/runner)

die() {
  echo "push.sh: $*" >&2
  exit 1
}

case "$SELFTEST" in quick | full | 0) ;; *) die "SELFTEST must be quick, full or 0" ;; esac
SHA=$(git -C "$REPO" rev-parse --short=12 HEAD)
REL="$SHA.$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
[[ "$REL" =~ ^[0-9a-f]{12}\.[0-9a-f]{6}$ ]] || die "bad release name $REL"
if [[ -n "$(git -C "$REPO" status --porcelain -- "${SHIP[@]}")" ]]; then
  echo "push.sh: warning: uncommitted changes under ${SHIP[*]} are NOT shipped (HEAD $SHA only)" >&2
fi
if [[ -n "$HMAC_SECRET_FILE" ]]; then
  [[ -f "$HMAC_SECRET_FILE" && ! -L "$HMAC_SECRET_FILE" ]] || die "HMAC_SECRET_FILE must be a regular file"
  [[ "$(stat -c %a "$HMAC_SECRET_FILE")" == 600 ]] || die "HMAC_SECRET_FILE must be mode 0600"
fi

# Runs on the target as the runner user. Arguments: release name, node dir name, selftest mode.
read -r -d '' REMOTE <<'REMOTE_SCRIPT' || true
set -euo pipefail
REL=$1
NODE_DIR=$2
SELFTEST=$3
export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
export DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}
base=$HOME/.local/opt/proofyard-runner
rel=$base/releases/$REL
cfg=$HOME/.config/proofyard
node=$HOME/.local/opt/$NODE_DIR/bin/node
cli=$rel/packages/runner/bin/proofyard-runner.js
unit=proofyard-runner.service

umask 022
mkdir -p "$rel"
tar -x -C "$rel" -f "$HOME/.cache/proofyard/release-$REL.tar"
rm -f "$HOME/.cache/proofyard/release-$REL.tar"
mkdir -p "$rel/node_modules/@proofyard"
ln -sfn ../../packages/receipts "$rel/node_modules/@proofyard/receipts"
# harness/ is bind-mounted read-only for container uid 1000, which is a subuid on this host
chmod -R a+rX "$rel/challenges"
ln -sfn "$NODE_DIR" "$HOME/.local/opt/node"

umask 077
mkdir -p "$cfg" "$HOME/.config/systemd/user"
chmod 700 "$cfg"
if [[ ! -e "$cfg/private.pem" ]]; then
  "$node" "$rel/packages/receipts/bin/proofyard-receipt.js" keygen "$cfg" >/dev/null
  echo "generated a new Ed25519 signing key in $cfg (private.pem stays on this host)"
fi
[[ -f "$cfg/private.pem" && ! -L "$cfg/private.pem" ]] || { echo "$cfg/private.pem is not a regular file" >&2; exit 1; }
mode=$(stat -c %a "$cfg/private.pem")
[[ "$mode" == 600 ]] || { echo "$cfg/private.pem has mode $mode, expected 600" >&2; exit 1; }
[[ -e "$cfg/runner.json" ]] || install -m 0600 "$rel/deploy/runner/runner.json.example" "$cfg/runner.json"
export PROOFYARD_CONFIG=$cfg/runner.json

if [[ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null || true)" != yes ]]; then
  loginctl enable-linger "$USER" || { echo "enable-linger failed; as root run: loginctl enable-linger $USER" >&2; exit 1; }
fi

if ! "$node" "$cli" check >"$rel/check.json"; then
  cat "$rel/check.json" >&2
  echo "check failed for release $REL; the live release is unchanged" >&2
  exit 1
fi
echo "check ok:"
cat "$rel/check.json"

was_active=0
systemctl --user is-active --quiet "$unit" && was_active=1
if [[ "$SELFTEST" != 0 ]]; then
  [[ "$was_active" == 1 ]] && systemctl --user stop "$unit"
  flag=--quick
  [[ "$SELFTEST" == full ]] && flag=
  # shellcheck disable=SC2086
  if ! "$node" "$cli" selftest $flag; then
    echo "selftest failed for release $REL; the live release is unchanged" >&2
    [[ "$was_active" == 1 ]] && systemctl --user start "$unit"
    exit 1
  fi
fi

prev=$(readlink "$base/current" 2>/dev/null || true)
ln -sfn "releases/$REL" "$base/current.new"
mv -T "$base/current.new" "$base/current"
install -m 0644 "$rel/deploy/runner/$unit" "$HOME/.config/systemd/user/$unit"
systemctl --user daemon-reload
systemctl --user enable "$unit" >/dev/null
systemctl --user restart "$unit"
sleep 8
if ! systemctl --user is-active --quiet "$unit"; then
  journalctl --user -u "$unit" -n 40 --no-pager >&2 || true
  if [[ -n "$prev" ]]; then
    ln -sfn "$prev" "$base/current.new"
    mv -T "$base/current.new" "$base/current"
    systemctl --user restart "$unit" || true
    echo "release $REL did not stay active; rolled back to $prev" >&2
  fi
  exit 1
fi

keep=$(readlink "$base/current")
find "$base/releases" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %f\n' | sort -rn | tail -n +6 | while read -r _ old; do
  [[ "releases/$old" == "$keep" || "releases/$old" == "$prev" ]] && continue
  rm -rf -- "${base:?}/releases/$old"
done
echo "live: $base/current -> $keep"
"$node" "$cli" pubkey
REMOTE_SCRIPT

if [[ "$DRY_RUN" == 1 ]]; then
  echo "target       $TARGET"
  echo "release      $REL (HEAD of ${SHIP[*]})"
  echo "node         v$NODE_VERSION (pinned SHA-256)"
  echo "hmac secret  ${HMAC_SECRET_FILE:-not sent}"
  echo "refs         $([[ -d "$REFS_REPO/.git" ]] && echo "$REFS_REPO" || echo "not found, not sent")"
  echo "selftest     $SELFTEST"
  echo "--- remote script ---"
  printf '%s\n' "$REMOTE"
  exit 0
fi

case "$(ssh "$TARGET" uname -m)" in
  aarch64 | arm64) ARCH=arm64 ;;
  x86_64) ARCH=x64 ;;
  *) die "unsupported target architecture" ;;
esac
NODE_DIR=node-v$NODE_VERSION-linux-$ARCH
NODE_TAR=$NODE_DIR.tar.xz
NODE_SHA=$(node_sha256 "$ARCH")

if ! ssh "$TARGET" "test -x ~/.local/opt/$NODE_DIR/bin/node"; then
  mkdir -p "$CACHE"
  if [[ ! -f "$CACHE/$NODE_TAR" ]]; then
    curl -fsSL --proto '=https' -o "$CACHE/$NODE_TAR.part" "https://nodejs.org/dist/v$NODE_VERSION/$NODE_TAR"
    mv "$CACHE/$NODE_TAR.part" "$CACHE/$NODE_TAR"
  fi
  echo "$NODE_SHA  $CACHE/$NODE_TAR" | sha256sum -c --quiet - || die "Node tarball checksum mismatch"
  ssh "$TARGET" "set -eu; umask 022; mkdir -p ~/.cache/proofyard ~/.local/opt; cat > ~/.cache/proofyard/$NODE_TAR; echo '$NODE_SHA  '\$HOME/.cache/proofyard/$NODE_TAR | sha256sum -c --quiet -; tar -xJ -C ~/.local/opt -f ~/.cache/proofyard/$NODE_TAR; rm -f ~/.cache/proofyard/$NODE_TAR" <"$CACHE/$NODE_TAR"
  echo "installed Node v$NODE_VERSION in ~/.local/opt/$NODE_DIR"
fi

if [[ -n "$HMAC_SECRET_FILE" ]]; then
  ssh "$TARGET" 'set -eu; umask 077; mkdir -p ~/.config/proofyard; chmod 700 ~/.config/proofyard; cat > ~/.config/proofyard/hmac.secret.new; mv -f ~/.config/proofyard/hmac.secret.new ~/.config/proofyard/hmac.secret' <"$HMAC_SECRET_FILE"
  echo "sent the HMAC secret over ssh stdin"
fi

if [[ -d "$REFS_REPO/.git" ]]; then
  git -C "$REFS_REPO" archive --format=tar HEAD challenges |
    ssh "$TARGET" 'set -eu; umask 077; d=$HOME/proofyard-refs; rm -rf "$d.new" "$d.old"; mkdir -p "$d.new"; tar -x -C "$d.new"; if [ -e "$d" ]; then mv "$d" "$d.old"; fi; mv "$d.new" "$d"; rm -rf "$d.old"'
  echo "synced reference solutions from $REFS_REPO ($(git -C "$REFS_REPO" rev-parse --short=12 HEAD))"
else
  echo "push.sh: warning: $REFS_REPO not found; the selftest matrix needs ~/proofyard-refs on the target" >&2
fi

git -C "$REPO" archive --format=tar HEAD "${SHIP[@]}" |
  ssh "$TARGET" "set -eu; umask 077; mkdir -p ~/.cache/proofyard; cat > ~/.cache/proofyard/release-$REL.tar"
ssh "$TARGET" bash -s -- "$REL" "$NODE_DIR" "$SELFTEST" <<<"$REMOTE"

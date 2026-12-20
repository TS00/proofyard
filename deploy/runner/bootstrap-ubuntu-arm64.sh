#!/usr/bin/env bash
# Idempotent bootstrap for a fresh Ubuntu 24.04 ARM64 Proofyard verifier VM
# (sized for a dedicated 4-vCPU / 8 GB RAM host such as Hetzner Cloud CAX21).
#
# Run once as root on the target VM:
#   sudo bash deploy/runner/bootstrap-ubuntu-arm64.sh [--pubkey /path/to/key.pub]
#
# What it configures:
#   1. Rootless Podman stack + firewall/utility packages
#   2. UFW: default deny incoming, allow OpenSSH (22/tcp), enable
#   3. Unprivileged runner user (`ce` by default, no sudo) with subuid/subgid,
#      systemd Linger, and cgroup v2 delegation (cpuset cpu io memory pids)
#   4. ~ce/.ssh/authorized_keys copied from --pubkey or /root/.ssh/authorized_keys
#
# Environment / flag overrides:
#   RUNNER_USER   (--user)       unprivileged runner account (default: ce)
#   ALLOWED_CPUS  (--cpus)       cgroup AllowedCPUs range (default: 0-3)
#   MEMORY_MAX    (--memory-max) cgroup MemoryMax limit (default: 7G)
#   CPU_QUOTA     (--cpu-quota)  cgroup CPUQuota limit (default: 400%)
#   IO_WEIGHT     (--io-weight)  cgroup IOWeight (default: 20)
#   SSH_PUBKEY_FILE (--pubkey)   SSH public key file to authorize for RUNNER_USER
set -euo pipefail

RUNNER_USER=${RUNNER_USER:-ce}
ALLOWED_CPUS=${ALLOWED_CPUS:-0-3}
MEMORY_MAX=${MEMORY_MAX:-7G}
CPU_QUOTA=${CPU_QUOTA:-400%}
IO_WEIGHT=${IO_WEIGHT:-20}
SSH_PUBKEY_FILE=${SSH_PUBKEY_FILE:-}

usage() {
  cat <<'EOF'
usage: sudo bash deploy/runner/bootstrap-ubuntu-arm64.sh [options]

options:
  --user <name>        unprivileged runner username (default: ce)
  --pubkey <path>      SSH public key file to authorize (default: copy /root/.ssh/authorized_keys)
  --cpus <range>       systemd AllowedCPUs (default: 0-3)
  --memory-max <size>  systemd MemoryMax (default: 7G)
  --cpu-quota <pct>    systemd CPUQuota (default: 400%)
  --io-weight <num>    systemd IOWeight (default: 20)
  -h, --help           show this help
EOF
}

die() {
  echo "bootstrap-ubuntu-arm64.sh: $*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) [[ $# -ge 2 ]] || die "--user requires a value"; RUNNER_USER=$2; shift 2 ;;
    --pubkey) [[ $# -ge 2 ]] || die "--pubkey requires a value"; SSH_PUBKEY_FILE=$2; shift 2 ;;
    --cpus) [[ $# -ge 2 ]] || die "--cpus requires a value"; ALLOWED_CPUS=$2; shift 2 ;;
    --memory-max) [[ $# -ge 2 ]] || die "--memory-max requires a value"; MEMORY_MAX=$2; shift 2 ;;
    --cpu-quota) [[ $# -ge 2 ]] || die "--cpu-quota requires a value"; CPU_QUOTA=$2; shift 2 ;;
    --io-weight) [[ $# -ge 2 ]] || die "--io-weight requires a value"; IO_WEIGHT=$2; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "$RUNNER_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "invalid RUNNER_USER: $RUNNER_USER"
[[ "$RUNNER_USER" != "root" ]] || die "RUNNER_USER must not be root"
[[ "$ALLOWED_CPUS" =~ ^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$ ]] || die "invalid ALLOWED_CPUS: $ALLOWED_CPUS"
[[ "$MEMORY_MAX" =~ ^[0-9]+[KMGT]$ ]] || die "invalid MEMORY_MAX: $MEMORY_MAX"
[[ "$CPU_QUOTA" =~ ^[0-9]+%$ ]] || die "invalid CPU_QUOTA: $CPU_QUOTA"
if ! [[ "$IO_WEIGHT" =~ ^[0-9]+$ ]] || (( IO_WEIGHT < 1 || IO_WEIGHT > 10000 )); then
  die "invalid IO_WEIGHT: $IO_WEIGHT"
fi
if [[ -n "$SSH_PUBKEY_FILE" ]]; then
  [[ -f "$SSH_PUBKEY_FILE" && -r "$SSH_PUBKEY_FILE" ]] || die "SSH_PUBKEY_FILE not readable: $SSH_PUBKEY_FILE"
fi

[[ "$(id -u)" -eq 0 ]] || die "must be run as root (try sudo)"

arch=$(uname -m)
case "$arch" in
  aarch64 | arm64) ;;
  *) die "expected arm64/aarch64 host, got $arch" ;;
esac

[[ -f /sys/fs/cgroup/cgroup.controllers ]] || die "cgroup v2 unified hierarchy is required (/sys/fs/cgroup/cgroup.controllers missing)"

echo "== [1/5] Installing rootless Podman stack and host utilities =="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
  podman \
  crun \
  uidmap \
  slirp4netns \
  fuse-overlayfs \
  passt \
  catatonit \
  dbus-user-session \
  ufw \
  curl \
  jq \
  git \
  ca-certificates

echo "== [2/5] Configuring UFW (default deny incoming, allow OpenSSH) =="
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
if ufw app list 2>/dev/null | grep -qw OpenSSH; then
  ufw allow OpenSSH >/dev/null
else
  ufw allow 22/tcp comment 'OpenSSH' >/dev/null
fi
ufw --force enable >/dev/null
ufw status

echo "== [3/5] Creating unprivileged user '$RUNNER_USER' with subuid/subgid =="
if ! id -u "$RUNNER_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$RUNNER_USER"
fi
RUNNER_UID=$(id -u "$RUNNER_USER")
RUNNER_GID=$(id -g "$RUNNER_USER")
RUNNER_HOME=$(getent passwd "$RUNNER_USER" | cut -d: -f6)
[[ -n "$RUNNER_HOME" && -d "$RUNNER_HOME" ]] || die "home directory for $RUNNER_USER not found"

if ! grep -q "^${RUNNER_USER}:" /etc/subuid 2>/dev/null; then
  usermod --add-subuids 100000-165535 "$RUNNER_USER"
fi
if ! grep -q "^${RUNNER_USER}:" /etc/subgid 2>/dev/null; then
  usermod --add-subgids 100000-165535 "$RUNNER_USER"
fi

echo "== [4/5] Enabling systemd Linger and cgroup v2 delegation for uid $RUNNER_UID =="
dropin_dir="/etc/systemd/system/user@${RUNNER_UID}.service.d"
install -d -m 0755 "$dropin_dir"
cat > "${dropin_dir}/delegate.conf" <<EOF
[Service]
Delegate=cpuset cpu io memory pids
AllowedCPUs=${ALLOWED_CPUS}
MemoryMax=${MEMORY_MAX}
CPUQuota=${CPU_QUOTA}
IOWeight=${IO_WEIGHT}
EOF
chmod 0644 "${dropin_dir}/delegate.conf"

loginctl enable-linger "$RUNNER_USER"
systemctl daemon-reload
if systemctl is-active --quiet "user@${RUNNER_UID}.service"; then
  systemctl set-property "user@${RUNNER_UID}.service" \
    "AllowedCPUs=${ALLOWED_CPUS}" \
    "MemoryMax=${MEMORY_MAX}" \
    "CPUQuota=${CPU_QUOTA}" \
    "IOWeight=${IO_WEIGHT}"
else
  systemctl start "user@${RUNNER_UID}.service"
fi

echo "== [5/5] Configuring SSH authorized_keys for '$RUNNER_USER' =="
key_src=""
if [[ -n "$SSH_PUBKEY_FILE" ]]; then
  key_src=$SSH_PUBKEY_FILE
elif [[ -s /root/.ssh/authorized_keys ]]; then
  key_src=/root/.ssh/authorized_keys
fi

install -d -m 0700 -o "$RUNNER_UID" -g "$RUNNER_GID" "${RUNNER_HOME}/.ssh"
auth_keys="${RUNNER_HOME}/.ssh/authorized_keys"
touch "$auth_keys"
chown "${RUNNER_UID}:${RUNNER_GID}" "$auth_keys"
chmod 0600 "$auth_keys"

added=0
if [[ -n "$key_src" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    if ! grep -Fqx -- "$line" "$auth_keys"; then
      printf '%s\n' "$line" >> "$auth_keys"
      added=$((added + 1))
    fi
  done < "$key_src"
  echo "authorized_keys updated from $key_src ($added key(s) added)"
else
  echo "warning: no --pubkey provided and /root/.ssh/authorized_keys is empty; add a key to $auth_keys before running push.sh" >&2
fi

host_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
host_ip=${host_ip:-<vm-ip>}
echo
echo "Bootstrap complete on $(hostname) ($arch):"
echo "  user:        ${RUNNER_USER} (uid=${RUNNER_UID}, linger=$(loginctl show-user "$RUNNER_USER" -p Linger --value 2>/dev/null || echo unknown))"
echo "  delegation:  ${dropin_dir}/delegate.conf (cpuset cpu io memory pids; AllowedCPUs=${ALLOWED_CPUS}, MemoryMax=${MEMORY_MAX}, CPUQuota=${CPU_QUOTA}, IOWeight=${IO_WEIGHT})"
echo "  podman:      $(podman --version)"
echo
echo "Next steps:"
echo "  1. As '${RUNNER_USER}' on this VM, build the verifier images:"
echo "       ssh ${RUNNER_USER}@${host_ip}"
echo "       git clone https://github.com/TS00/proofyard.git ~/proofyard-src"
echo "       cd ~/proofyard-src && bash images/build.sh"
echo "     (If the rebuilt image digests differ from deploy/runner/images.json, update images.json and challenges/*/challenge.json.)"
echo "  2. From your workstation, deploy the runner and run selftest:"
echo "       HMAC_SECRET_FILE=<path-to-0600-hmac-secret> bash deploy/runner/push.sh ${RUNNER_USER}@${host_ip}"
echo "  3. Pin the Ed25519 public key printed by push.sh in the web server configuration if this is a new runner."

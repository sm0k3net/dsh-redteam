#!/usr/bin/env bash
# Give one local user access to an existing Docker daemon, immediately and after restarts.
# Run from the operator's terminal:  ./scripts/enable-docker-access.sh [user]
set -euo pipefail

TARGET_USER="${1:-${SUDO_USER:-$USER}}"
if [[ "$(id -u)" -ne 0 ]]; then
  echo "This script needs root; re-run it with sudo." >&2
  exit 1
fi
if ! getent group docker >/dev/null; then
  groupadd docker
fi
usermod -aG docker "$TARGET_USER"
command -v setfacl >/dev/null || apt-get install -y acl
setfacl -m "u:${TARGET_USER}:rw" /var/run/docker.sock
install -d -m 0755 /etc/systemd/system/docker.service.d
cat > /etc/systemd/system/docker.service.d/20-redteam-acl.conf <<CONF
[Service]
# Keep the socket usable for the operator after Docker recreates it.
ExecStartPost=/usr/bin/setfacl -m u:${TARGET_USER}:rw /var/run/docker.sock
CONF
systemctl daemon-reload
echo "Docker access granted to ${TARGET_USER}."
echo "The ACL applies now; group membership applies to new login sessions."
echo "Verify with: docker info --format '{{.ServerVersion}}'"

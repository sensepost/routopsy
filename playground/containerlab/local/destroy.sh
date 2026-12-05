#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sudo containerlab destroy -t local.clab.yml -c || true
for b in clablocal clabremote; do
  sudo iptables -D FORWARD -i "$b" -j ACCEPT 2>/dev/null || true
  sudo iptables -D FORWARD -o "$b" -j ACCEPT 2>/dev/null || true
  ip link show "$b" >/dev/null 2>&1 && sudo ip link del "$b" || true
done
echo "Lab, bridges and FORWARD rules removed."

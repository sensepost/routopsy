#!/usr/bin/env bash
# Tear down the lab and remove the host bridge it used.
set -euo pipefail

BRIDGE=clabospf
cd "$(dirname "$0")"

sudo containerlab destroy -t ospf.clab.yml -c || true

# containerlab adds a FORWARD ACCEPT rule for the bridge and does not remove it.
sudo iptables -D FORWARD -i "$BRIDGE" -j ACCEPT 2>/dev/null || true
sudo iptables -D FORWARD -o "$BRIDGE" -j ACCEPT 2>/dev/null || true

if ip link show "$BRIDGE" >/dev/null 2>&1; then
  sudo ip link del "$BRIDGE"
fi
echo "Lab and bridge $BRIDGE removed."

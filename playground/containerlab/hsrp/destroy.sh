#!/usr/bin/env bash
set -euo pipefail
BRIDGE=clabhsrp
cd "$(dirname "$0")"
sudo containerlab destroy -t hsrp.clab.yml -c || true
sudo iptables -D FORWARD -i "$BRIDGE" -j ACCEPT 2>/dev/null || true
sudo iptables -D FORWARD -o "$BRIDGE" -j ACCEPT 2>/dev/null || true
ip link show "$BRIDGE" >/dev/null 2>&1 && sudo ip link del "$BRIDGE" || true
echo "Lab and bridge $BRIDGE removed."

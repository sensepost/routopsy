#!/usr/bin/env bash
# Tear the range down and remove the host bridges it created.
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab destroy -t routopsy-range.clab.yml -c || true

for br in clabrangecore clabrangek8s; do
  sudo iptables -D FORWARD -i "$br" -j ACCEPT 2>/dev/null || true
  sudo iptables -D FORWARD -o "$br" -j ACCEPT 2>/dev/null || true
  ip link show "$br" >/dev/null 2>&1 && sudo ip link del "$br"
done

echo "Range and host bridges removed."

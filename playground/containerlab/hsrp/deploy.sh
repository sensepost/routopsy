#!/usr/bin/env bash
# Create the host bridge for the segment, put the attacker (host) on it, deploy.
set -euo pipefail
BRIDGE=clabhsrp
cd "$(dirname "$0")"
ip link show "$BRIDGE" >/dev/null 2>&1 || sudo ip link add "$BRIDGE" type bridge
sudo ip link set "$BRIDGE" up
sudo ip addr replace 10.71.71.254/24 dev "$BRIDGE"
sudo containerlab deploy -t hsrp.clab.yml
cat <<MSG

Lab up. Legitimate hsrp owns VIP 10.71.71.100; victim defaults through it. Attack from the
host (from routopsy-toolkit/):

  sudo .venv/bin/python main.py --interface clabhsrp --protocol hsrp --scan --count 5
  sudo .venv/bin/python main.py --interface clabhsrp --protocol hsrp --attack --target 10.71.71.2 --count 5

Tear down: ./destroy.sh
MSG

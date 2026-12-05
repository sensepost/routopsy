#!/usr/bin/env bash
# Create the host bridge for the BGP segment, give the host an address on it,
# then deploy the lab. Run from this directory.
set -euo pipefail

BRIDGE=clabbgp
HOST_IP=10.20.20.254/24
cd "$(dirname "$0")"

if ! ip link show "$BRIDGE" >/dev/null 2>&1; then
  sudo ip link add "$BRIDGE" type bridge
fi
sudo ip link set "$BRIDGE" up
sudo ip addr replace "$HOST_IP" dev "$BRIDGE"

sudo containerlab deploy -t bgp.clab.yml

cat <<'EOF'

Lab up. R1 (10.20.20.1) and R2 (10.20.20.2) peer over unauthenticated iBGP in
AS 65000 on segment 10.20.20.0/24. Attack from the host (from routopsy-toolkit/):

  sudo .venv/bin/python main.py --interface clabbgp --protocol bgp --scan
  sudo .venv/bin/python main.py --interface clabbgp --protocol bgp --inject 6.6.6.0/24 --target 10.20.20.1

Verify the injected prefix on the other speaker:

  sudo docker exec clab-routopsybgp-r2 vtysh -c "show ip bgp"

Tear down with ./destroy.sh
EOF

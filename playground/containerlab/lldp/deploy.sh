#!/usr/bin/env bash
# Deploy the LLDP recon lab. Both nodes use the routopsy image (build it first:
#   docker build -t routopsy -f ../../../routopsy-toolkit/Dockerfile ../../../routopsy-toolkit
# ).
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab deploy -t lldp.clab.yml

cat <<'EOF'

Lab up. "CoreSwitch-01" is advertising LLDP on the link to the attacker.

  # Passively discover and decode the neighbour:
  sudo docker exec clab-routopsylldp-attacker \
    routopsy --lldp-scan --interface eth1 --scan-timeout 12

Expect a neighbour with system name CoreSwitch-01, a RouterOS-style description,
Bridge+Router capabilities, management IP 10.10.10.1 and VLAN 10 "SERVERS".

Tear down with ./destroy.sh
EOF

#!/usr/bin/env bash
# Deploy the flood-and-learn VXLAN overlay lab. The VTEP/bridge netdevs are
# created inside the container netns by the topology's exec: blocks, so no host
# bridge is needed -- but the host kernel must provide the vxlan module.
set -euo pipefail
cd "$(dirname "$0")"

sudo modprobe vxlan

sudo containerlab deploy -t vxlan.clab.yml

cat <<'EOF'

Lab up. Flood-and-learn VXLAN (VNI 5000, UDP 4789) stretches overlay L2
10.123.123.0/24 across underlay 172.31.31.0/30. r1 (10.123.123.1) and r2
(10.123.123.2) run OSPF over the overlay; a client (192.168.10.0/24) sits behind
r1 and a DC host (192.168.20.0/24) behind r2.

Verify the overlay, FDB learning and OSPF adjacency:

  # OSPF neighbour (adjacency formed ACROSS the VXLAN overlay):
  sudo docker exec clab-routopsyvxlan-r1 vtysh -c "show ip ospf neighbor"

  # FDB on r1 -- r2's overlay MAC learned via the data plane, reached over UDP:
  sudo docker exec clab-routopsyvxlan-r1 bridge fdb show dev vxlan100

  # r1 learned the DC prefix over the overlay:
  sudo docker exec clab-routopsyvxlan-r1 vtysh -c "show ip route ospf"

  # End-to-end across the overlay: client -> DC host
  sudo docker exec clab-routopsyvxlan-host1 ping -c3 192.168.20.11

Tear down with ./destroy.sh
EOF

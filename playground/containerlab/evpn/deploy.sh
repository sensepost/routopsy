#!/usr/bin/env bash
# Deploy the EVPN-VXLAN fabric lab. The VTEP/bridge netdevs are created inside
# the leaf container netns by the topology's exec: blocks, so no host bridge is
# needed -- but the host kernel must provide the vxlan module.
set -euo pipefail
cd "$(dirname "$0")"

sudo modprobe vxlan

sudo containerlab deploy -t evpn.clab.yml

cat <<'EOF'

Lab up. VXLAN VNI 10100 stretches L2 10.100.100.0/24 across a leaf-spine fabric
with a BGP EVPN control plane: leaf1 (VTEP lo 10.0.0.1) and leaf2 (VTEP lo
10.0.0.2) peer the spine (iBGP route-reflector, lo 10.0.0.254) over OSPF-reachable
loopbacks; host1 (10.100.100.11) sits behind leaf1 and host2 (.12) behind leaf2.

Give the fabric ~40s to converge (OSPF may briefly show ExStart while the
underlay comes up -- that is normal; wait for Full), then verify the CONTROL
plane:

  # EVPN session leaf -> spine RR (should be Established):
  sudo docker exec clab-routopsyevpn-leaf1 vtysh -c "show bgp l2vpn evpn summary"

  # The VNI learned from the kernel VXLAN netdev:
  sudo docker exec clab-routopsyevpn-leaf1 vtysh -c "show evpn vni"

  # EVPN routes: Type-3 (IMET, per-VTEP) + Type-2 (MAC) once hosts have spoken:
  sudo docker exec clab-routopsyevpn-leaf1 vtysh -c "show bgp l2vpn evpn"

  # Make the hosts speak so MACs are learned + advertised as Type-2, then look:
  sudo docker exec clab-routopsyevpn-host1 ping -c3 10.100.100.12
  sudo docker exec clab-routopsyevpn-leaf1 vtysh -c "show evpn mac vni 10100"

host2's MAC shows up on leaf1 as learned via VXLAN to 10.0.0.2 (leaf2's loopback)
-- carried entirely by the EVPN control plane, no data-plane flood-and-learn.

Tear down with ./destroy.sh
EOF

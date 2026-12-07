#!/usr/bin/env bash
# Create the host bridge for the auth-cracking segment, put the host on it,
# disable multicast snooping (so the IGP hellos flood to the host port), then
# deploy the lab. Run from this directory.
set -euo pipefail

BRIDGE=clabcrack
HOST_IP=10.99.99.254/24
cd "$(dirname "$0")"

if ! ip link show "$BRIDGE" >/dev/null 2>&1; then
  sudo ip link add "$BRIDGE" type bridge
fi
sudo ip link set "$BRIDGE" up
# Flood multicast to every port, including the host, so OSPF/RIP/IS-IS hellos
# are sniffable from the host rather than being pruned by IGMP snooping.
sudo ip link set "$BRIDGE" type bridge mcast_snooping 0
# Put the host on the segment.
sudo ip addr replace "$HOST_IP" dev "$BRIDGE"

sudo containerlab deploy -t auth-cracking.clab.yml

cat <<'EOF'

Lab up. Authenticated speakers on segment 10.99.99.0/24:

  ospf  10.99.99.1  OSPFv2 keyed-MD5  (key ospfkey123)
  rip   10.99.99.2  RIPv2  keyed-MD5  (key ripkey123)
  isis  10.99.99.3  IS-IS  HMAC-MD5   (key isiskey123)
  bgp1  10.99.99.4  \ iBGP TCP-MD5    (key bgpkey123)
  bgp2  10.99.99.5  /

Crack the IGP keys straight off the bridge (from routopsy-toolkit/):

  sudo .venv/bin/python main.py --crack --interface clabcrack --wordlist ../playground/containerlab/auth-cracking/wordlist.txt

For the BGP TCP-MD5 session (unicast between the peers), capture inside a peer
first, then crack the pcap -- see WALKTHROUGH.md.

Tear down with ./destroy.sh
EOF

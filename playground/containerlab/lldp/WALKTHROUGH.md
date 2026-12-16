# LLDP recon walkthrough

Passive Layer-2 reconnaissance with `routopsy --lldp-scan`. Network devices
announce themselves with LLDP (802.1AB) roughly every 30 seconds, leaking
identity, model/firmware, port, management IP, capabilities and VLAN membership
to anyone on the link. No packets are sent at the target -- you just listen.

## Topology

```
  switch (CoreSwitch-01) eth1 <---> eth1 attacker (routopsy --lldp-scan)
```

LLDP is a **nearest-neighbour** protocol: the destination is a link-local group
MAC (`01:80:c2:00:00:0e`) that the first 802.1D bridge consumes rather than
forwards. So an attacker hears the switch it is directly plugged into -- modelled
here as a point-to-point link. (This is also why LLDP recon is validated on a
direct link, not across a bridge.)

Both nodes run the routopsy image. The `switch` node runs a small LLDP advertiser
(`lldp_advertiser.py`) built from routopsy's own TLV constants, so it emits
exactly the switch-style TLVs the decoder reads.

## Run it

```bash
# Build the routopsy image once:
docker build -t routopsy -f ../../../routopsy-toolkit/Dockerfile ../../../routopsy-toolkit

./deploy.sh

sudo docker exec clab-routopsylldp-attacker \
  routopsy --lldp-scan --interface eth1 --scan-timeout 12

./destroy.sh
```

## What you should see

A decoded neighbour:

* **System name** CoreSwitch-01, **description** a RouterOS-style switch string
* **Chassis ID** the switch's MAC, **port** `ether1`
* **Capabilities** Bridge + Router
* **Management address** `10.10.10.1`  <- where you'd point the next attack
* **VLAN** 10 "SERVERS" (port-VLAN + VLAN-name TLVs)

That management IP and VLAN list are the recon payoff: LLDP hands an attacker the
device's management plane and VLAN layout for free.

> Note: the advertiser is a lab stand-in for a managed switch's LLDP agent. The
> decoder itself (PR #48) was also validated against real hardware -- a UniFi
> Express 7 advertising its firmware, management IPs and VLANs.

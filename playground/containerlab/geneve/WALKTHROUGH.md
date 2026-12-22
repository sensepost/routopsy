# GENEVE overlay lab — walkthrough

A **flood-and-learn GENEVE** overlay with a routing protocol riding it — the
pattern behind NSX-T / OVN datacentre fabrics and AWS Gateway Load Balancer
appliance insertion, and the scenario the Routopsy GENEVE track attacks. This
lab stands it up and proves the overlay, the data-plane MAC learning, the OSPF
adjacency *across* the overlay, and end-to-end reachability — the ground truth
the attack relies on. The attack itself (a rogue endpoint that FDB-poisons onto
the segment and then hijacks the routing) is shipped: see **[GENEVE overlay
hijacking](https://github.com/sensepost/routopsy/wiki/GENEVE-Overlay)** for the
`--geneve-scan` → `--geneve-inject` → `--geneve-connect` chain.

```
   client 192.168.10.0/24                     DC/ESXi 192.168.20.0/24
     host1 .11                                      host2 .11
        |  eth2                                  eth2 |
       r1  ============ underlay 172.31.31.0/30 ============  r2
   (endpoint) eth1   GENEVE VNI 5000 / UDP 6081      eth1 (endpoint)
        |                                                   |
        +-------- stretched overlay L2 10.123.123.0/24 -----+
                  r1 .1   <===== OSPF area 0 =====>   r2 .2
```

- **Flood-and-learn, no control plane.** Each endpoint is a Linux GENEVE netdev
  (`geneve100`, VNI 5000) bridged into `br-ovl`. There is **no EVPN / no BGP for
  the tunnel** — endpoints learn `{MAC → remote endpoint IP}` from the data
  plane (the FDB), and BUM traffic is head-end-replicated to the single
  configured `remote`. The GENEVE base header carries the VNI plus a protocol
  type (here Transparent Ethernet Bridging, `0x6558`).
- **Routing over the overlay.** r1 and r2 put an SVI (`br-ovl`) on the stretched
  segment `10.123.123.0/24` and run **OSPF** to each other across it. r1
  advertises the client net, r2 the DC net — so the client reaches the DC purely
  via a route learned over the GENEVE overlay.

> **Lab host only.** Creates GENEVE/bridge netdevs inside the container
> namespaces. Needs Docker, [containerlab](https://containerlab.dev/install/),
> the host `geneve` kernel module (`deploy.sh` loads it), and ~500 MB RAM.
> Check support first: `ip link add gnvtest type geneve id 1 remote 192.0.2.1
> dstport 6081 && ip link del gnvtest` — "Unknown device type" means the kernel
> lacks GENEVE and this lab cannot run there.

## 1. Deploy

```bash
cd playground/containerlab/geneve
./deploy.sh
```

## 2. Confirm the overlay and data-plane learning

```bash
# r1's GENEVE + overlay SVI exist:
sudo docker exec clab-routopsygeneve-r1 ip -br addr show br-ovl geneve100

# FDB: r2's overlay MAC has been learned via the data plane and maps to r2's
# UNDERLAY IP (172.31.31.2) -- plus the all-zeros BUM/flood entry:
sudo docker exec clab-routopsygeneve-r1 bridge fdb show dev geneve100
#   00:00:00:00:00:00 dst 172.31.31.2 ... self permanent   <- BUM flood target
#   <r2-mac>          dst 172.31.31.2 self                  <- learned from traffic
```

That learned entry is the whole point of the track: the kernel wrote it from
received GENEVE traffic, keyed only on VNI + port — it does **not** verify the
outer source IP (the basis of the data-plane hijack the attack track automates).

## 3. Confirm OSPF adjacency across the overlay

```bash
sudo docker exec clab-routopsygeneve-r1 vtysh -c "show ip ospf neighbor"
```

> **Give it ~40 seconds.** On a broadcast segment OSPF waits one dead-interval
> (the DR-election *wait timer*, 40 s) before electing a DR, so immediately after
> deploy the neighbour sits at `2-Way/DROther`. That is expected — it then moves
> to `Full/DR`:
>
> ```
> Neighbor ID     Pri State      ...  Interface
> 10.123.123.2      1 Full/DR    ...  br-ovl:10.123.123.1
> ```

The OSPF Hellos (multicast `224.0.0.5`) are themselves BUM frames flooded across
the GENEVE overlay — the adjacency *is* riding the overlay.

## 4. Confirm end-to-end reachability over the overlay

```bash
# r1 learned the DC prefix via OSPF over the overlay:
sudo docker exec clab-routopsygeneve-r1 vtysh -c "show ip route ospf"
#   O>* 192.168.20.0/24 [110/20] via 10.123.123.2, br-ovl

# client -> DC host, across the stretched overlay:
sudo docker exec clab-routopsygeneve-host1 ping -c3 192.168.20.11
```

## What the attack track does

A rogue endpoint that can reach r1/r2 on UDP 6081 with the right VNI can
FDB-poison its way onto `10.123.123.0/24` (the kernel accepts its GENEVE packets
without checking the source), then join this OSPF adjacency and inject a
more-specific (e.g. `192.168.20.123/32`) to steal the DC traffic. Routopsy
automates that end-to-end: `--geneve-scan` finds the VNI, `--geneve-inject` gets
the foothold and poisons the FDB, and `--geneve-connect` stands up a kernel
GENEVE netdev so the normal `--scan`/`--attack` engine peers OSPF/BGP across the
overlay and injects. See the **[GENEVE overlay
hijacking](https://github.com/sensepost/routopsy/wiki/GENEVE-Overlay)** wiki page
for the full workflow.

## Tear down

```bash
./destroy.sh
```

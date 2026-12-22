# Routopsy playground — containerlab labs

[containerlab](https://containerlab.dev/) labs for practising Routopsy against
real routing daemons. They replace the hand-rolled Docker Compose labs in the
parent directory with proper network topologies: each lab puts one or more
[FRRouting](https://frrouting.org/) routers on a shared L2 segment (a host
Linux bridge) that Routopsy sniffs and attacks from the host — exactly the
position an attacker has on a real LAN.

| Lab | Protocol | What it stands up |
|-----|----------|-------------------|
| [`ospf/`](ospf) | OSPFv2 | One FRR router speaking unauthenticated OSPF. |
| [`rip/`](rip)   | RIPv2 | One FRR router speaking unauthenticated RIPv2 (fast timers). |
| [`eigrp/`](eigrp) | EIGRP | One FRR router speaking unauthenticated EIGRP (AS 100). |
| [`isis/`](isis) | IS-IS | One FRR router speaking unauthenticated IS-IS (level-2). |
| [`bgp/`](bgp)  | BGP | Two FRR routers peering over unauthenticated iBGP (AS 65000). |
| [`local/`](local) | OSPF (`-local`) | Multi-subnet lab for `--inject-local` / `--redirect-local`: a remote source, a router, and a host on the attacker's subnet. |
| [`vrrp/`](vrrp) | VRRP (FHRP) | A keepalived master owning a virtual-IP gateway + a victim; Routopsy takes the gateway over. |
| [`hsrp/`](hsrp) | HSRP (FHRP) | A **simulated** HSRP active router (a scapy speaker — no open-source HSRP daemon exists) + a victim. |
| [`lldp/`](lldp) | LLDP recon (L2) | A switch advertising LLDP (802.1AB) + an attacker on the link; Routopsy passively decodes the neighbour's identity, management IP and VLANs with `--lldp-scan`. |
| [`stp/`](stp) | STP/RSTP (L2) | Two Linux-bridge switches running STP + an attacker foothold; Routopsy takes over the root bridge with `--stp-takeover`. |
| [`arp/`](arp) | ARP MITM (L2) | A victim, its gateway, a server behind the gateway and an attacker on one segment; Routopsy ARP-poisons the path with `--arp-mitm` and reports the intercepted peers. |
| [`vlan/`](vlan) | VLAN hopping (L2) | Two VLAN-filtering bridge switches on an 802.1Q trunk (native VLAN 1) + an attacker on VLAN 1 and a victim on VLAN 20; Routopsy double-tags a frame into VLAN 20 with `--vlan-hop`. |
| [`gre/`](gre) | GRE tunnel injection (Overlay) | Two FRR sites joined by a GRE tunnel (OSPF over it) + an attacker on the underlay that is not the peer; r2 decapsulates unvalidated GRE (CVE-2024-7595), so Routopsy injects into the far site and `--gre-scan` proves it. |
| [`auth-cracking/`](auth-cracking) | OSPF / RIP / IS-IS / BGP | Five routers speaking **authenticated** (keyed-MD5 / HMAC / TCP-MD5) routing, to practise offline key recovery with `main.py --crack`. |
| [`range/`](range) | **the big lab** | One enterprise-shaped topology (~19 nodes) stitching five zones together — campus L2+FHRP, an OSPF/BGP core, an EVPN-VXLAN DC fabric, a GRE/SD-WAN edge, and a k8s/CNI BGP corner — so you can roam and attack each from one lab. |

Each lab has a `WALKTHROUGH.md` with the full attack, step by step.

## The big lab (`range/`)

The per-protocol labs above each prove one technique in isolation. The
[`range/`](range) lab composes as many of them as possible into a single
realistic network, so you can practise moving between zones. It has two attacker
vantages, because Routopsy has two execution models: the scapy / raw-socket
attacks (STP, VLAN-hop, GRE inject, EVPN hijack, every `--*-scan`) run from an
in-topology `attacker` container, while the dockerised-engine attacks (DRP route
injection, BGP service hijack, FHRP VIP takeover) run from the Docker host over
the host bridges `deploy.sh` creates — exactly as the `ospf/`, `bgp/` and `vrrp/`
labs do. See [`range/WALKTHROUGH.md`](range/WALKTHROUGH.md) for the per-zone
attacks and `sudo containerlab graph -t range/routopsy-range.clab.yml` for a
browser view of the topology.

The Docker Compose FHRP lab under [`../FHRP`](../FHRP) (keepalived master/backup)
remains as an alternative for VRRP without containerlab.

## Requirements

- Linux host with **Docker** and **root** (same as Routopsy itself).
- **containerlab** — install it per the official instructions:
  <https://containerlab.dev/install/>. It is not bundled here; it installs a
  system binary, so run the installer yourself and review it first.
- Routopsy set up in [`../../routopsy-toolkit`](../../routopsy-toolkit)
  (`cd ../../routopsy-toolkit && uv sync`).

The FRR routers use the containerlab FRR image
(`quay.io/frrouting/frr:containerlab-10.7.1`), pulled automatically on first
deploy.

## How the labs are wired

containerlab does not create host bridges itself, so each lab ships a
`deploy.sh` that:

1. creates the host bridge for the segment (e.g. `clabospf`) and gives the host
   an address on it, so Routopsy's weaponised router can peer over the segment;
2. runs `containerlab deploy`.

`destroy.sh` tears the lab down, removes the bridge, and cleans up the
`FORWARD` iptables rules containerlab leaves behind.

```bash
cd ospf
./deploy.sh        # stand up the lab (prints the attack commands)
./destroy.sh       # tear it all down
```

Routers are reachable as `clab-<lab>-<node>` (e.g. `clab-routopsyospf-r1`);
inspect them with `sudo docker exec <name> vtysh -c "<command>"` or
`sudo containerlab inspect -t <lab>.clab.yml`.

> Only run these against networks you are authorised to test. The labs are
> isolated on their own host bridge, but they do stand up real routing daemons.

## Adding more protocols

Every DRP lab here follows one pattern: an FRR node with the matching
`daemons:` entry and a `startup-config`, linked to a `bridge` node that the host
sniffs. To add another, copy the `ospf/` lab and swap the daemon and config.

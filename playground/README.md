# Routopsy playground

Deliberately vulnerable networks for practising Routopsy attacks safely, built
from containers and Docker Compose. Run these on a lab host you control — they
stand up routing/FHRP daemons with weak or no authentication.

> Requires Docker with the Compose v2 plugin (`docker compose`). The FHRP
> helper script also falls back to the legacy `docker-compose` binary.

> **containerlab labs:** [`containerlab/`](containerlab) has labs for every
> protocol rebuilt as [containerlab](https://containerlab.dev/) topologies —
> OSPF, RIP, EIGRP, IS-IS, BGP, the `-local` intercepts, and FHRP (VRRP + a
> simulated HSRP) — each with a step-by-step walkthrough. Recommended if you
> already use containerlab; see [`containerlab/README.md`](containerlab/README.md).
> The Docker Compose labs below remain for a plain-Docker setup.

## DRP — Dynamic Routing Protocols (`DRP/`)

A small OSPF/RIP/EIGRP network: an [FRRouting](https://frrouting.org/) router
(`R1`) and a victim host sharing its network namespace.

| File | Scenario |
|------|----------|
| `minilab.yml` | Base lab — OSPF, RIP and EIGRP with no authentication. |
| `minilab_auth.yml` | Same, but with routing authentication configured. |
| `minilab_22.yml` | Variant topology. |
| `bgp_lab.yml` | Two FRR routers (`BGP_R1`/`BGP_R2`) in AS 65000 peering over **unauthenticated** iBGP, plus a victim host. |

```bash
cd DRP
docker compose -f minilab.yml up -d

# inspect the router
docker exec R1 vtysh -c "show ip ospf"
docker exec R1 vtysh -c "show ip route"

docker compose -f minilab.yml down
```

The router image is pinned to `frrouting/frr:v8.4.1`. Daemons are selected in
`frr_configs/daemons`; per-router protocol configs live under
`frr_configs/R<n>/`.

### BGP lab

```bash
cd DRP
docker compose -f bgp_lab.yml up -d

# watch the two routers establish an unauthenticated iBGP session
docker exec BGP_R1 vtysh -c "show ip bgp summary"
docker exec BGP_R1 vtysh -c "show ip bgp"

docker compose -f bgp_lab.yml down
```

`BGP_R1` (172.30.0.10) and `BGP_R2` (172.30.0.20) peer in AS 65000 with no
TCP-MD5, advertising `203.0.113.0/24` and `198.51.100.0/24`. Point Routopsy at
the lab interface with `--protocol bgp --scan` to fingerprint the speakers,
then `--inject`/`--redirect` against a `--target` to weaponise the session.
BGP daemons for the lab are selected in `frr_configs/bgp_daemons`; router
configs live under `frr_configs/BGP_R1/` and `frr_configs/BGP_R2/`.

## FHRP — First-Hop Redundancy Protocols (`FHRP/`)

A VRRP master/slave pair (keepalived) plus a victim, wired so the victim routes
through the virtual IP.

```bash
cd FHRP
./vulnerable_vrrp_network.sh up      # create network + containers
./vulnerable_vrrp_network.sh down    # tear down
```

`master_vrrp.conf` / `slave_vrrp.conf` hold the keepalived configs.

## Attacking the lab

From the host, point Routopsy at the interface facing the lab network and run a
scan, then an attack, against the chosen protocol. See
[`../routopsy-toolkit/README.md`](../routopsy-toolkit/README.md) for the full
command reference.

# routopsy-toolkit

The core of Routopsy. It sniffs for vulnerable Dynamic Routing Protocol (DRP)
and First-Hop Redundancy Protocol (FHRP) traffic, then deploys a weaponised
"virtual router" (an [FRRouting](https://frrouting.org/) container) to inject
routes or hijack the first hop and redirect victim traffic through the attacker.

## Supported protocols

| Class | Protocols |
|-------|-----------|
| DRP   | OSPFv2, EIGRP, RIP, BGP, IS-IS |
| FHRP  | HSRP (v1 & v2), VRRP |

BGP targets are fingerprinted from their OPEN message; a session carried
without a TCP-MD5 signature is reported as unauthenticated. The weaponised
router then peers with the victim and injects/redistributes routes. By default
it uses the victim's observed ASN as its own local ASN (the internal-BGP case —
a compromised iBGP peer or route-reflector client); for an eBGP target, pass
`--asn <n>` with the ASN the victim expects from this peer.

## Requirements

Routopsy drives the Linux routing stack and `iptables` directly and deploys its
virtual routers as Docker containers, so it **must run on Linux as root**, with a
working Docker daemon. macOS/WSL can install the Python deps but cannot run the
attacks (no Linux routing stack, `iptables`, or host networking).

- Linux, run as `root`
- the `iptables` binary (iptables-nft or iptables-legacy both work; Routopsy
  shells out to it, so it follows the host's `update-alternatives` choice)
- Docker (daemon running; the user running Routopsy must reach the socket)
- Python 3.8+ (verified on 3.12 and 3.14)

`netifaces` is a C extension with no prebuilt wheels, so a build toolchain is
needed to install it.

### Debian / Ubuntu / Kali

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv gcc python3-dev iptables docker.io docker-cli
```

> On Debian 13 (trixie) the `docker.io` package ships only the daemon — install
> `docker-cli` as well for the `docker` client. Older releases bundle both.

## Install

```bash
cd routopsy-toolkit
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Dependencies are pinned in [`requirements.txt`](requirements.txt) to versions
verified to install and import on current Python (netifaces 0.11.0,
scapy 2.8.0, netaddr 1.3.0, docker 7.2.0, pyroute2 0.9.7, colorama 0.4.6).

## Usage

Run as root (route/iptables manipulation and raw sockets require it):

```bash
sudo .venv/bin/python main.py --interface <iface> [options]
```

| Flag | Description |
|------|-------------|
| `--interface <iface>` | **Required.** Interface the attack is launched from. |
| `--scan` | Sniff for vulnerable routing/FHRP traffic and report targets. |
| `--attack` | Launch the attack against discovered targets. |
| `--protocol {ospf,eigrp,rip,vrrp,hsrp} [...]` | Restrict scan/attack to these protocols. |
| `--target <id>` | Device with a vulnerable config to attack (from the scan). |
| `--inject <cidr> [...]` | Advertise/inject these networks (e.g. `10.20.30.0/24`, `1.1.1.1/32`). |
| `--redirect <cidr> [...]` | Redirect this victim traffic to the attacker. |
| `--inject-local <cidr> [...]` | Inject routes, keeping traffic forwarding locally. |
| `--redirect-local <cidr> [...]` | Redirect traffic, keeping local forwarding. |
| `--count <n>` | Number of packets to capture while scanning (default 1, or unlimited when `--scan-timeout` is set). |
| `--scan-timeout <s>` | Stop the scan after `<s>` seconds even if `--count` packets haven't arrived. Use this for quiet protocols like BGP, whose OPEN only appears on session (re)establishment — a fixed `--count` can otherwise block indefinitely. |
| `--attack-count <n>` | HSRP attack duration in packets (default 100). |
| `--asn <n>` | BGP only: local ASN for the weaponised router. Defaults to the victim's observed ASN (iBGP); set it to the ASN the victim expects from this peer to target an **eBGP** session. |
| `--password <pass>` | Password for protocols using crypto/plaintext auth. |
| `--path <dir>` | Where generated router configs are read/written (default `/tmp/config`). |
| `--clean` | Tear down containers, iptables rules and blackhole routes. |

Passing any of `--inject`, `--redirect`, `--inject-local` or `--redirect-local`
implies `--scan --attack`.

### Example

```bash
# Scan for vulnerable OSPF speakers on eth0
sudo .venv/bin/python main.py --interface eth0 --protocol ospf --scan

# Inject a route for 10.0.0.0/8 via a weaponised OSPF router
sudo .venv/bin/python main.py --interface eth0 --protocol ospf --inject 10.0.0.0/8

# Inject a prefix into an unauthenticated BGP peer
sudo .venv/bin/python main.py --interface eth0 --protocol bgp --inject 203.0.113.0/24 --target <victim-ip>

# Inject into an unauthenticated IS-IS domain
sudo .venv/bin/python main.py --interface eth0 --protocol isis --inject 10.44.44.0/24 --target <victim-ip>

# Clean up afterwards
sudo .venv/bin/python main.py --interface eth0 --clean
```

## Practice lab

The [`../playground`](../playground) directory ships vulnerable DRP and FHRP
networks you can stand up with Docker Compose to exercise Routopsy safely. See
the playground README for details.

## Notes

- The virtual-router image is pinned in one place, `FRR_IMAGE` in
  [`docker_wrapper.py`](docker_wrapper.py) — bump it there.
- Only run Routopsy against networks you are authorised to test.

For protocol background and walkthroughs, see the project Wiki:
<https://github.com/sensepost/routopsy/wiki>

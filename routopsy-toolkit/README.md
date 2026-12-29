# routopsy-toolkit

The core of Routopsy. It sniffs for vulnerable Dynamic Routing Protocol (DRP)
and First-Hop Redundancy Protocol (FHRP) traffic, then deploys a weaponised
"virtual router" (an [FRRouting](https://frrouting.org/) container) to inject
routes or hijack the first hop and redirect victim traffic through the attacker.

## Supported protocols

| Class | Protocols |
|-------|-----------|
| DRP   | OSPFv2, EIGRP, RIP, BGP, IS-IS |
| FHRP  | HSRP (v1 & v2), VRRP, GLBP |
| Overlay | VXLAN (RFC 7348), GRE tunnel injection (RFC 2784, CVE-2024-7595), IP-in-IP tunnel injection (RFC 2003, CVE-2020-10136), 6in4/SIT tunnel injection (RFC 4213, CVE-2025-23018) |
| L2 | LLDP recon (802.1AB), STP/RSTP root takeover (802.1D/802.1w), ARP MITM (RFC 826), VLAN double-tag hopping (802.1Q) |

BGP targets are fingerprinted from their OPEN message; a session carried
without a TCP-MD5 signature is reported as unauthenticated. The weaponised
router then peers with the victim and injects/redistributes routes. By default
it uses the victim's observed ASN as its own local ASN (the internal-BGP case —
a compromised iBGP peer or route-reflector client); for an eBGP target, pass
`--asn <n>` with the ASN the victim expects from this peer.

First-hop redundancy protocols (HSRP, VRRP, GLBP) are attacked by winning the
election for the role that owns the virtual gateway IP, then forwarding the
victim traffic that now routes through the attacker. For GLBP this is the Active
Virtual Gateway (AVG): Routopsy advertises itself at the maximum priority, and
on a priority tie wins by the higher interface IP, exactly as GLBP's own
election does. A group using cleartext authentication is still taken over —
Routopsy echoes the password sniffed from the real AVG, or one supplied with
`--password`; MD5-authenticated groups are reported and skipped.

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

All Python dependencies are pure-Python wheels, so no build toolchain is needed.

### Debian / Ubuntu / Kali

```bash
sudo apt update
sudo apt install -y iptables docker.io docker-cli
```

> On Debian 13 (trixie) the `docker.io` package ships only the daemon — install
> `docker-cli` as well for the `docker` client. Older releases bundle both.

## Install

Routopsy is packaged with a `pyproject.toml` and a pinned `uv.lock`, so
[uv](https://docs.astral.sh/uv/) sets up a reproducible environment in one step
(no manual venv). [Install uv](https://docs.astral.sh/uv/getting-started/installation/),
then:

```bash
cd routopsy-toolkit
uv sync            # creates .venv and installs the exact locked dependencies
```

This also installs a `routopsy` console command into the environment. Dependencies
are pinned in [`pyproject.toml`](pyproject.toml) / `uv.lock` (scapy 2.8.0,
netaddr 1.3.0, docker 7.2.0, pyroute2 0.9.7, colorama 0.4.6).

Prefer pip? `pip install .` from `routopsy-toolkit/` works too.

### Docker

A [`Dockerfile`](Dockerfile) builds a self-contained image (no local Python/uv
setup needed). Build it from the repo root:

```bash
docker build -t routopsy -f routopsy-toolkit/Dockerfile routopsy-toolkit
```

Routopsy drives the host network directly, so the container needs host
networking and raw-socket capabilities. The DRP engine (`--attack` against
OSPF/BGP/etc.) also launches a sibling FRR router container, so it needs the
host Docker socket as well:

```bash
docker run --rm -it \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -v /var/run/docker.sock:/var/run/docker.sock \
  routopsy --interface eth0 --scan
```

Capability notes:

- **Scan / VXLAN recon / injection:** `--network host --cap-add NET_RAW --cap-add NET_ADMIN` is enough.
- **FHRP MITM** (HSRP/GLBP `--attack`, which toggles `net.ipv4.ip_forward` via `sysctl`): add `--privileged` so the container may write host sysctls.
- **DRP routing attacks** (`--attack` on OSPF/BGP/IS-IS/RIP): keep the `-v /var/run/docker.sock:/var/run/docker.sock` mount so routopsy can deploy its weaponised FRR router.
- **VXLAN kernel follow-through** (`--vxlan-connect`): bare-metal Linux host only — the same constraint as running routopsy directly (see the overlay docs).

The image is Linux-only for live use: Docker Desktop on macOS/Windows runs in a
VM and `--network host` will not expose the real interfaces.

## Usage

Run as root (route/iptables manipulation and raw sockets require it). `uv run`
executes the installed `routopsy` command inside the project environment:

```bash
sudo -E uv run routopsy --interface <iface> [options]
```

(`sudo -E` preserves your environment so `uv` is found and the project venv is
used. Equivalently: `sudo .venv/bin/routopsy --interface <iface> …`.)

| Flag | Description |
|------|-------------|
| `--interface <iface>` | **Required.** Interface the attack is launched from. |
| `--lldp-scan` | Passive L2 recon: listen for LLDP (802.1AB) and report neighbour identity, model, port, management IP and VLANs. Self-contained; pair with `--scan-timeout` (default 35s). |
| `--stp-scan` | Passive L2 recon: observe STP/RSTP BPDUs and report the current root bridge, every transmitting bridge, and whether we'd win the election. Self-contained; `--scan-timeout` (default 10s). |
| `--stp-takeover` | L2 attack: become the STP root bridge by emitting superior BPDUs, then verify. **Disruptive.** `--stp-priority` (default 0), hold for `--scan-timeout` (default 30s), `--stp-rstp` for RSTP BPDUs. |
| `--arp-mitm` | L2 attack: ARP-poison a `--arp-victim`<->`--arp-gateway` path to become on-path, forward transparently, and feed the intercepted conversation into the `--report`. Hold for `--scan-timeout` (default 30s); caches are restored on exit. `--arp-gateway` defaults to the host default gateway. |
| `--vlan-hop` | L2 attack: 802.1Q double-tag hop. Inject a frame tagged outer=`--vlan-native` (trunk native VLAN, popped by the first switch) + inner=`--vlan-target` into a VLAN you can't reach. One-way. Payload = an ICMP probe (`--vlan-target-ip`) or a gratuitous ARP (`--vlan-arp-mac`); `--vlan-src-ip`, `--vlan-count`. |
| `--scan` | Sniff for vulnerable routing/FHRP traffic and report targets. |
| `--attack` | Launch the attack against discovered targets. |
| `--protocol {ospf,eigrp,rip,bgp,isis,vrrp,hsrp,glbp} [...]` | Restrict scan/attack to these protocols. |
| `--target <id>` | Device with a vulnerable config to attack (from the scan). |
| `--inject <cidr> [...]` | Advertise/inject these networks (e.g. `10.20.30.0/24`, `1.1.1.1/32`). |
| `--redirect <cidr> [...]` | Redirect this victim traffic to the attacker. |
| `--inject-local <cidr> [...]` | Inject routes, keeping traffic forwarding locally. |
| `--redirect-local <cidr> [...]` | Redirect traffic, keeping local forwarding. |
| `--count <n>` | Number of packets to capture while scanning (default 1, or unlimited when `--scan-timeout` is set). |
| `--scan-timeout <s>` | Stop the scan after `<s>` seconds even if `--count` packets haven't arrived. Use this for quiet protocols like BGP, whose OPEN only appears on session (re)establishment — a fixed `--count` can otherwise block indefinitely. |
| `--attack-count <n>` | HSRP/GLBP attack duration in packets (default 100). |
| `--asn <n>` | BGP only: local ASN for the weaponised router. Defaults to the victim's observed ASN (iBGP); set it to the ASN the victim expects from this peer to target an **eBGP** session. |
| `--password <pass>` | Password for protocols using crypto/plaintext auth. |
| `--path <dir>` | Where generated router configs are read/written (default `/tmp/config`). |
| `--clean` | Tear down containers, iptables rules and blackhole routes. |
| `--crack` | Offline-crack captured authentication (see below). Self-contained mode. |
| `--wordlist <file>` | Wordlist for `--crack`. Optional if only exporting with `--john`. |
| `--pcap <file>` | Crack packets from this pcap instead of capturing live. |
| `--john <file>` | Also write captured hashes as John the Ripper lines for GPU cracking. |

Passing any of `--inject`, `--redirect`, `--inject-local` or `--redirect-local`
implies `--scan --attack`.

## Offline authentication cracking

The scanner only weaponises *unauthenticated* speakers — a speaker using
cryptographic authentication is reported but skipped, because injecting needs
the key. `--crack` recovers that key offline: it captures the authenticated
packets (live on `--interface`, or from `--pcap`), recomputes each protocol's
keyed digest for every word in `--wordlist`, and prints the ones it recovers.
Feed a recovered key back into the matching attack with `--password` to inject
into the session the scanner had to skip. For an OSPF speaker using MD5,
`--scan` prints a hint pointing here.

| Protocol | Authentication | Construction |
|----------|----------------|--------------|
| OSPFv2 | keyed-MD5 (RFC 2328-D) | `MD5(packet ‖ key₁₆)` |
| RIPv2  | keyed-MD5 (RFC 2082)   | `MD5(datagram[:-16] ‖ key₁₆)` |
| IS-IS  | HMAC-MD5 (RFC 5304)    | `HMAC-MD5(key, PDU)` |
| BGP    | TCP-MD5 (RFC 2385)     | `MD5(pseudohdr ‖ segment ‖ key)` |
| HSRPv1 | MD5 (RFC 1828)         | `MD5(keyblock ‖ salt ‖ key)` |
| EIGRP  | MD5 (Cisco)            | `MD5(packet ‖ key, zero-padded ≥16)` |

```bash
# Live: capture authenticated traffic on an interface and crack it
sudo -E uv run routopsy --crack --interface eth0 --wordlist rockyou.txt --scan-timeout 25

# Offline: crack a pcap you already have
sudo -E uv run routopsy --crack --pcap capture.pcap --wordlist rockyou.txt
```

For a key that isn't in your wordlist, export the hashes to a GPU rig with
`--john`. The lines use the John the Ripper "jumbo" formats `net-md5`
(OSPF/RIP), `tcp-md5` (BGP), `hsrp` and `eigrp` (IS-IS has no John format):

```bash
sudo -E uv run routopsy --crack --pcap capture.pcap --john hashes.txt
john --format=net-md5 --wordlist=rockyou.txt hashes.txt
```

A ready-made practice lab with authenticated OSPF/RIP/IS-IS/BGP speakers is in
[`../playground/containerlab/auth-cracking`](../playground/containerlab/auth-cracking).

## Layer-2 reconnaissance (LLDP)

Before you can attack the routing, you have to understand the switching. LLDP
(802.1AB) is an announce-only protocol: every participating device multicasts a
description of itself (to `01:80:c2:00:00:0e`, EtherType `0x88cc`) roughly every
30 seconds. `--lldp-scan` passively listens on an interface and decodes those
announcements — no frame is sent — leaking each neighbour's identity, model and
firmware (system description), the port you are plugged into, its management IP,
and its VLAN membership. That is the map the DRP/FHRP/VXLAN attacks then build
on (which VLAN is management, what the upstream switch is, where the gateway
lives).

```bash
# Listen 45s for LLDP neighbours on eth0 (LLDP announces ~every 30s)
sudo -E uv run routopsy --lldp-scan --interface eth0 --scan-timeout 45
```

Because the "nearest bridge" group address is consumed (not forwarded) by
802.1D bridges, you learn about the switch you are *directly* attached to.
`--lldp-scan` is self-contained — it ignores the `--protocol`/`--scan`/`--attack`
machinery. Practise against [`../playground/containerlab/lldp`](../playground/containerlab/lldp).

## STP root-bridge takeover

Spanning Tree elects one **root bridge** by comparing Bridge IDs (2-byte
priority + 6-byte MAC); the lowest wins and all L2 forwarding bends toward it.
The election authenticates nothing, so a superior BPDU (a lower Bridge ID) makes
*you* the root — pulling traffic paths toward your port, and on a two-port
foothold onto an interception path. `--stp-scan` observes the tree first;
`--stp-takeover` claims the root and then verifies.

```bash
# See the current root bridge and whether we'd win:
sudo -E uv run routopsy --stp-scan --interface eth0 --scan-timeout 8

# Become the root bridge (priority 0) and hold it for 30s:
sudo -E uv run routopsy --stp-takeover --interface eth0 --scan-timeout 30
```

The default BPDU is a classic 802.1D Configuration BPDU — processed by both
Linux kernel bridges and RSTP switches (RSTP falls back to STP compatibility on
a port hearing legacy BPDUs); pass `--stp-rstp` to emit RSTP BPDUs instead.

> **Disruptive.** Taking over the root reshapes a live L2 segment and can
> black-hole or loop traffic. Only run it where you are authorised to disrupt
> the segment, and keep out-of-band access. Switches with **BPDU guard** /
> **root guard** will block or err-disable the attack; `--stp-takeover` reports
> those cases. Practise against [`../playground/containerlab/stp`](../playground/containerlab/stp).

## ARP MITM (on-path interception)

ARP (RFC 826) authenticates nothing: a host caches whatever `is-at` it hears for
an IP. `--arp-mitm` replies to a victim that the gateway's IP is at *your* MAC
(and tells the gateway the reverse), enables host IP forwarding so the path stays
transparent, and sniffs the victim's conversations that now flow through you.

Commodity tools already do ARP spoofing; routopsy's angle is **integration** — the
intercepted peers are written into the same network-visibility report the L3
attacks produce, so an L2 foothold answers the same "what can I now see?" question.

```bash
# Sit between 10.0.0.10 and its gateway for 20s and write the report:
sudo -E uv run routopsy --arp-mitm --arp-victim 10.0.0.10 --arp-gateway 10.0.0.1 \
                        --interface eth0 --scan-timeout 20 --report mitm.html
```

Each side is poisoned with both an ARP reply (creates a missing entry) and a
request (merge-updates an existing one). A victim whose gateway entry is actively
`REACHABLE` may hold the real MAC until it ages — you still intercept the return
path; an idle/stale entry flips both directions. Caches are re-announced to their
true mappings on exit.

> **Disruptive / interception.** This silently intercepts another host's traffic.
> Only on networks you are authorised to test. Practise against
> [`../playground/containerlab/arp`](../playground/containerlab/arp).

### Example

```bash
# Passively map the directly-attached switch with LLDP
sudo -E uv run routopsy --lldp-scan --interface eth0 --scan-timeout 45

# Become the STP root bridge (disruptive; lab/authorised only)
sudo -E uv run routopsy --stp-takeover --interface eth0 --scan-timeout 30

# Sit on-path via ARP and report what the victim talks to (authorised only)
sudo -E uv run routopsy --arp-mitm --arp-victim 10.0.0.10 --interface eth0 \
                        --scan-timeout 20 --report mitm.html

# Scan for vulnerable OSPF speakers on eth0
sudo -E uv run routopsy --interface eth0 --protocol ospf --scan

# Inject a route for 10.0.0.0/8 via a weaponised OSPF router
sudo -E uv run routopsy --interface eth0 --protocol ospf --inject 10.0.0.0/8

# Inject a prefix into an unauthenticated BGP peer
sudo -E uv run routopsy --interface eth0 --protocol bgp --inject 203.0.113.0/24 --target <victim-ip>

# Inject into an unauthenticated IS-IS domain
sudo -E uv run routopsy --interface eth0 --protocol isis --inject 10.44.44.0/24 --target <victim-ip>

# Take over a GLBP virtual gateway and man-in-the-middle its clients
sudo -E uv run routopsy --interface eth0 --protocol glbp --scan --attack --target <avg-ip>

# Clean up afterwards
sudo -E uv run routopsy --interface eth0 --clean
```

## VLAN hopping (802.1Q double-tagging)

An 802.1Q trunk carries its **native VLAN** untagged, so a switch pops one tag
when forwarding a native-VLAN frame onto the trunk. `--vlan-hop` abuses that: it
sends a frame with **two** tags — outer = the native VLAN (the first switch pops
it), inner = a target VLAN — so the frame lands in a VLAN the attacker was never
supposed to reach. Segmentation broken with a crafted frame.

It is **one-way** (the inner tag only survives the first hop, and replies have no
tagged path back), so it *injects* rather than opening a session — an ICMP probe,
or a gratuitous ARP to poison a cache in a VLAN you can't route to.

```bash
# Hop an ICMP echo from the native VLAN into VLAN 20:
sudo -E uv run routopsy --vlan-hop --interface eth0 --vlan-native 1 --vlan-target 20 \
                        --vlan-target-ip 10.0.20.10 --vlan-src-ip 10.0.20.66

# Or inject a gratuitous ARP to poison a VLAN-20 host's cache from outside it:
sudo -E uv run routopsy --vlan-hop --interface eth0 --vlan-native 1 --vlan-target 20 \
                        --vlan-src-ip 10.0.20.1 --vlan-arp-mac 02:11:22:33:44:55
```

Preconditions: you must sit on the trunk's **native VLAN**, and the inner VLAN
must be trunked to the target switch. Setting the native VLAN to an unused,
tagged ID defeats the attack.

> **Breaks segmentation.** Only on networks you are authorised to test. Practise
> against [`../playground/containerlab/vlan`](../playground/containerlab/vlan).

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

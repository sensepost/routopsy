"""VXLAN overlay reconnaissance.

VXLAN (RFC 7348) tunnels Ethernet frames inside UDP (default dport 4789; Linux
historically used 8472). A VTEP decapsulates any well-formed VXLAN packet whose
24-bit VNI matches a locally configured tunnel -- it does NOT verify the outer
source IP. That is the whole weakness: an attacker with IP reachability to a
VTEP's VXLAN port can inject frames straight onto an overlay segment, and can
enumerate which VNIs a VTEP serves by watching for a decapsulated reply.

This module is deliberately targeted recon, not mass scanning: you name a victim
VTEP and (optionally) the overlay subnet you expect behind it, and Routopsy
sweeps a range of VNIs with an encapsulated ARP probe, reporting which VNIs are
live and any overlay IP/MAC it learns from the replies.

Prior art: Tung Hoang's public "VxLAN-Scanner" (BH USA 2025 / DEF CON 33,
"From Spoofing to Tunneling") pioneered this discovery technique. Ours is kept
minimal and aimed at a single authorised target during an engagement.
"""

from scapy.all import (
    Ether, IP, UDP, ARP, VXLAN, RandShort, AsyncSniffer, sendp, conf,
)

import ipaddress
import random

import sys
sys.path.append("..")

# Standard IANA VXLAN port; 8472 is the pre-standard Linux default, still common.
VXLAN_DEFAULT_PORT = 4789
VXLAN_LINUX_PORT = 8472

# VXLAN flags byte: the I ("Instance") bit (0x08) declares the VNI field valid.
# A VTEP ignores the VNI -- and typically drops the frame -- without it.
VXLAN_FLAG_VNI_VALID = 0x08

BROADCAST_MAC = 'ff:ff:ff:ff:ff:ff'


def random_unicast_mac():
    """Return a random locally-administered *unicast* MAC.

    scapy's RandMAC() can set the least-significant bit of the first octet (the
    group bit), producing a multicast address. Real VTEPs and Linux/RouterOS
    bridges silently reject ARP whose sender hardware address is multicast and
    never learn it, so a probe built with such a MAC draws no reply. We force
    the first octet to 0x02: group bit clear (unicast), locally-administered bit
    set. Verified against a physical MikroTik hAP ac3 (RouterOS 7.21), which
    only answered once the sender MAC was unicast.
    """
    return '02:%02x:%02x:%02x:%02x:%02x' % tuple(random.randint(0, 255) for _ in range(5))


def parse_vni_range(spec):
    """Expand a VNI spec string into a sorted, de-duplicated list of ints.

    Accepts comma-separated singletons and inclusive ``a-b`` ranges, e.g.
    ``"5000"``, ``"1-100"``, ``"1-100,5000,9000-9003"``. VNIs are 24-bit, so
    valid values are 0..16777215; anything outside that raises ValueError.
    """
    vnis = set()
    for chunk in str(spec).split(','):
        chunk = chunk.strip()
        if not chunk:
            continue
        if '-' in chunk:
            lo_s, hi_s = chunk.split('-', 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                lo, hi = hi, lo
            for vni in range(lo, hi + 1):
                vnis.add(vni)
        else:
            vnis.add(int(chunk))
    for vni in vnis:
        if vni < 0 or vni > 0xFFFFFF:
            raise ValueError('VNI {} out of range (0-16777215)'.format(vni))
    return sorted(vnis)


def _overlay_probe_targets(overlay_cidr):
    """Pick inner ARP target(s) and a spoofed source for an overlay subnet.

    We ARP for the two addresses most likely to answer -- the first usable host
    (``.1``, the typical gateway/SVI) and the last usable host (``.254``-style)
    -- and source the probe from a high host address unlikely to collide.
    Returns (list_of_target_ips, source_ip).
    """
    net = ipaddress.ip_network(str(overlay_cidr), strict=False)
    hosts = list(net.hosts())
    if not hosts:
        # /31 or /32 -- just use the network/address itself.
        addr = str(net.network_address)
        return [addr], addr
    targets = [str(hosts[0])]
    if len(hosts) > 1:
        targets.append(str(hosts[-1]))
    # Source from an address near the top of the range, clear of the targets.
    src = str(hosts[-2]) if len(hosts) > 2 else str(hosts[0])
    return targets, src


def build_probe(target_ip, vni, overlay_target_ip, overlay_src_ip,
                port=VXLAN_DEFAULT_PORT, src_mac=None):
    """Craft a VXLAN-encapsulated ARP request for one VNI.

    Outer: IP(dst=target VTEP)/UDP(dport=port). Inner: a broadcast ARP
    "who-has overlay_target_ip" from our (spoofed) overlay IP/MAC. If the VTEP
    serves ``vni`` it decapsulates and floods the ARP; a host answering teaches
    the VTEP {our MAC -> our outer IP}, so the unicast ARP reply is
    re-encapsulated straight back to us -- confirming the VNI and leaking the
    responder's overlay IP/MAC.
    """
    if src_mac is None:
        src_mac = random_unicast_mac()
    outer = IP(dst=target_ip) / UDP(sport=RandShort(), dport=port)
    vxlan = VXLAN(vni=vni, flags=VXLAN_FLAG_VNI_VALID)
    inner = (Ether(src=src_mac, dst=BROADCAST_MAC) /
             ARP(op=1, hwsrc=src_mac, psrc=overlay_src_ip,
                 hwdst='00:00:00:00:00:00', pdst=overlay_target_ip))
    return outer / vxlan / inner


def parse_reply(packet, port=VXLAN_DEFAULT_PORT):
    """Extract overlay intel from a VXLAN packet, or None if it isn't one.

    Returns a dict with the ``vni`` and, when the inner frame is an ARP reply or
    carries an inner IP, the ``inner_src_mac`` / ``inner_src_ip`` of whatever
    answered on the overlay. ``outer_src`` is the VTEP's underlay source.
    """
    if not packet.haslayer(VXLAN):
        return None
    if packet.haslayer(UDP):
        udp = packet[UDP]
        if port not in (udp.sport, udp.dport):
            return None
    vx = packet[VXLAN]
    info = {
        'vni': vx.vni,
        'outer_src': packet[IP].src if packet.haslayer(IP) else None,
        'inner_src_mac': None,
        'inner_src_ip': None,
    }
    inner = vx.payload
    if inner.haslayer(ARP):
        arp = inner[ARP]
        info['inner_src_mac'] = arp.hwsrc
        info['inner_src_ip'] = arp.psrc
    elif inner.haslayer(Ether):
        eth = inner[Ether]
        info['inner_src_mac'] = eth.src
        if eth.haslayer(IP):
            info['inner_src_ip'] = eth[IP].src
    return info


def scan_vni(target_ip, vni, overlay_targets, overlay_src, iface,
             port=VXLAN_DEFAULT_PORT, timeout=2.0):
    """Probe one VNI on one VTEP. Returns a list of discovery dicts (maybe empty).

    Sends an ARP probe for each candidate overlay target and listens for a
    re-encapsulated reply from the VTEP carrying the same VNI.
    """
    bpf = 'udp and src host {} and (port {})'.format(target_ip, port)
    sniffer = AsyncSniffer(iface=iface, filter=bpf, store=True)
    sniffer.start()

    src_mac = random_unicast_mac()
    probes = [build_probe(target_ip, vni, tgt, overlay_src, port=port, src_mac=src_mac)
              for tgt in overlay_targets]
    # sendp at L2 so our chosen inner frame is transmitted verbatim; Scapy fills
    # the outer Ethernet header for the interface.
    for probe in probes:
        sendp(Ether() / probe, iface=iface, verbose=0)

    import time as _time
    _time.sleep(timeout)
    captured = sniffer.stop() or []

    found = {}
    for pkt in captured:
        info = parse_reply(pkt, port=port)
        if not info or info['vni'] != vni:
            continue
        key = (info['inner_src_ip'], info['inner_src_mac'])
        if key not in found:
            found[key] = info
    return list(found.values())


def scan(target_ip, vnis, overlay_cidr, iface, ports=None, timeout=2.0,
         progress=None):
    """Sweep ``vnis`` on ``target_ip``. Returns {vni: [discovery, ...]} for live VNIs.

    ``progress`` is an optional callable(vni, port, hits) for live reporting.
    """
    if ports is None:
        ports = [VXLAN_DEFAULT_PORT]
    if overlay_cidr:
        overlay_targets, overlay_src = _overlay_probe_targets(overlay_cidr)
    else:
        # No overlay hint: probe a broadcast-ish RFC5737 doc address so a VTEP
        # that floods the frame still reveals itself via BUM, though replies are
        # less likely without a real overlay target to ARP for.
        overlay_targets, overlay_src = (['192.0.2.1'], '192.0.2.254')

    results = {}
    for port in ports:
        for vni in vnis:
            hits = scan_vni(target_ip, vni, overlay_targets, overlay_src,
                            iface, port=port, timeout=timeout)
            if progress:
                progress(vni, port, hits)
            if hits:
                results.setdefault(vni, [])
                for h in hits:
                    h['port'] = port
                    results[vni].append(h)
    return results

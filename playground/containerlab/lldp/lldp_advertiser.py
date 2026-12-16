#!/usr/bin/env python3
"""Minimal LLDP advertiser for the routopsy LLDP lab.

Emits a switch-style 802.1AB LLDPDU on a loop so `routopsy --lldp-scan` on the
directly-attached link has a real LLDP speaker to discover and decode. The frame
is built from routopsy's *own* `lldp` TLV constants, so it exercises exactly what
the decoder expects -- chassis/port id, TTL, system name/description, a Bridge+
Router capability bitmap, an IPv4 management address, and 802.1 port-VLAN +
VLAN-name TLVs.

This stands in for a managed switch's LLDP agent so the lab is self-contained and
deterministic (no package installs, no internet). Note: PR #48 (the LLDP decoder
itself) was additionally validated against real hardware -- a UniFi Express 7.

Usage: lldp_advertiser.py [interface]   (default: eth1)
"""

import os
import struct
import sys
import time

from routopsy.protocols import lldp
from scapy.all import Ether, sendp, get_if_list, get_if_hwaddr

IFACE = sys.argv[1] if len(sys.argv) > 1 else 'eth1'
INTERVAL = 5  # seconds between advertisements (switches use ~30s; faster for labs)


def tlv(tlv_type, value):
    """One LLDP TLV: 7-bit type, 9-bit length, value."""
    return struct.pack('!H', ((tlv_type & 0x7F) << 9) | (len(value) & 0x1FF)) + value


def build_lldpdu(mac):
    """A rich, switch-style LLDPDU sourced from `mac`."""
    chassis = tlv(lldp.TLV_CHASSIS_ID,
                  bytes([lldp.CHASSIS_SUBTYPE_MAC]) + bytes.fromhex(mac.replace(':', '')))
    port = tlv(lldp.TLV_PORT_ID, bytes([5]) + b'ether1')          # subtype 5 = ifname
    ttl = tlv(lldp.TLV_TTL, struct.pack('!H', 120))
    port_desc = tlv(lldp.TLV_PORT_DESC, b'ether1 - uplink to access layer')
    sys_name = tlv(lldp.TLV_SYSTEM_NAME, b'CoreSwitch-01')
    sys_desc = tlv(lldp.TLV_SYSTEM_DESC, b'Routopsy Lab Switch, RouterOS-style v7.25, 24x1G + 2xSFP+')
    # caps: Bridge (bit2) + Router (bit4), both supported and enabled -> 0x14
    caps = tlv(lldp.TLV_SYSTEM_CAPABILITIES, struct.pack('!HH', 0x14, 0x14))
    # management address: IPv4 10.10.10.1
    mgmt_body = (bytes([5, lldp.ADDR_FAMILY_IPV4]) + bytes([10, 10, 10, 1])
                 + bytes([2]) + struct.pack('!I', 1) + bytes([0]))
    mgmt = tlv(lldp.TLV_MANAGEMENT_ADDRESS, mgmt_body)
    # 802.1 Port VLAN ID = 10
    pvid = tlv(lldp.TLV_ORG_SPECIFIC, lldp.OUI_8021 + bytes([1]) + struct.pack('!H', 10))
    # 802.1 VLAN Name: id 10 "SERVERS"
    vname = tlv(lldp.TLV_ORG_SPECIFIC,
                lldp.OUI_8021 + bytes([3]) + struct.pack('!H', 10) + bytes([7]) + b'SERVERS')
    # 802.3 Max Frame Size 1500
    mfs = tlv(lldp.TLV_ORG_SPECIFIC, lldp.OUI_8023 + bytes([4]) + struct.pack('!H', 1500))
    end = tlv(lldp.TLV_END, b'')
    return b''.join([chassis, port, ttl, port_desc, sys_name, sys_desc,
                     caps, mgmt, pvid, vname, mfs]) + end


def main():
    # containerlab wires the veth shortly after the container starts; wait for
    # the interface to appear, then bring it up before sending.
    for _ in range(240):
        if IFACE in get_if_list():
            break
        time.sleep(0.5)
    os.system('ip link set {} up'.format(IFACE))
    time.sleep(1)

    mac = get_if_hwaddr(IFACE)
    frame = Ether(dst='01:80:c2:00:00:0e', src=mac, type=lldp.LLDP_ETHERTYPE) / build_lldpdu(mac)
    print('Advertising LLDP on {} as CoreSwitch-01 ({}) every {}s'.format(IFACE, mac, INTERVAL),
          flush=True)
    while True:
        sendp(frame, iface=IFACE, verbose=0)
        time.sleep(INTERVAL)


if __name__ == '__main__':
    main()

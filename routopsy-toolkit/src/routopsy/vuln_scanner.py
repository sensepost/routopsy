from scapy.contrib.eigrp import *
from scapy.contrib.ripng import *
from scapy.all import *
from scapy.contrib.ospf import OSPF_Hdr, OSPF_Hello, OSPF_LLS_Hdr, OSPF_DBDesc, OSPF_LSReq, OSPF_LSA_Hdr, \
    OSPF_LSReq_Item, OSPF_LSUpd, OSPF_Router_LSA, OSPF_Link, OSPF_LSAck

load_contrib('ospf')

from routopsy import protocol_parser
from routopsy.state import user_var
from routopsy.state import vulnerable_eigrp_packets
from routopsy.state import vulnerable_hsrp_packets
from routopsy.state import vulnerable_ospf_packets
from routopsy.state import vulnerable_rip_packets
from routopsy.state import vulnerable_vrrp_packets
from routopsy.state import vulnerable_bgp_packets
from routopsy.state import vulnerable_isis_packets
from routopsy.utility import protocols

from routopsy.protocols import hsrp
from routopsy.protocols.hsrp_packet import HSRP_PACKET
from routopsy.protocols import vrrp
from routopsy.protocols.vrrp_packet import VRRP_PACKET
from routopsy.protocols import ospf
from routopsy.protocols.ospf_packet import OSPF_PACKET
from routopsy.protocols import eigrp
from routopsy.protocols.eigrp_packet import EIGRP_PACKET
from routopsy.protocols import rip
from routopsy.protocols.rip_packet import RIP_PACKET
from routopsy.protocols import bgp
from routopsy.protocols.bgp_packet import BGP_PACKET
from routopsy.protocols import isis
from routopsy.protocols.isis_packet import ISIS_PACKET
from routopsy.protocols import glbp
from routopsy.protocols.glbp_packet import GLBP_PACKET
from routopsy.state import vulnerable_glbp_packets

import colorama
from colorama import Fore, Back, Style
colorama.init(autoreset=True)

# FIXME not the best check for uniques, see if we can improve this. for now we will just look at source is              
def check_if_unique(packet, v_packets):
    exists = False

    for v_packet in v_packets:
        if packet.source_ip == v_packet.source_ip:
            exists = True

    return exists

def parent_start(packet):

    def detect_vulnerable_network_protocols(packet):
        if packet.haslayer('OSPF Hello') and 'ospf' in user_var.protocol:
            if ospf.detect_if_vulnerable(packet):
                vulnerable_ospf_packet = OSPF_PACKET()
                vulnerable_ospf_packet.set_data(*ospf.get_packet_data(packet),True)

                if not check_if_unique(vulnerable_ospf_packet, vulnerable_ospf_packets):
                    vulnerable_ospf_packets.append(vulnerable_ospf_packet)

        if packet.haslayer('EIGRP') and 'eigrp' in user_var.protocol:
            if eigrp.detect_if_vulnerable(packet):
                vulnerable_eigrp_packet = EIGRP_PACKET()
                vulnerable_eigrp_packet.set_data(*eigrp.get_packet_data(packet), True)

                if not check_if_unique(vulnerable_eigrp_packet, vulnerable_eigrp_packets):
                    vulnerable_eigrp_packets.append(vulnerable_eigrp_packet)

        if packet.haslayer('RIP header') and 'rip' in user_var.protocol:
            if rip.detect_if_vulnerable(packet):
                vulnerable_rip_packet = RIP_PACKET()
                vulnerable_rip_packet.set_data(*rip.get_packet_data(packet),True)

                if not check_if_unique(vulnerable_rip_packet, vulnerable_rip_packets):
                    vulnerable_rip_packets.append(vulnerable_rip_packet)

        if packet.haslayer('VRRP') and 'vrrp' in user_var.protocol:
            if vrrp.detect_if_vulnerable(packet):
                vulnerable_vrrp_packet = VRRP_PACKET()
                vulnerable_vrrp_packet.set_data(*vrrp.get_packet_data(packet),True)

                if not check_if_unique(vulnerable_vrrp_packet, vulnerable_vrrp_packets):
                    vulnerable_vrrp_packets.append(vulnerable_vrrp_packet)

        if packet.haslayer('HSRP') and 'hsrp' in user_var.protocol:
            if hsrp.detect_if_vulnerable(packet):
                vulnerable_hsrp_packet = HSRP_PACKET()
                vulnerable_hsrp_packet.set_data(*hsrp.get_packet_data(packet),True)

                if not check_if_unique(vulnerable_hsrp_packet, vulnerable_hsrp_packets):
                    vulnerable_hsrp_packets.append(vulnerable_hsrp_packet)

        # GLBP has no scapy layer; match it on its UDP port instead.
        if (packet.haslayer('UDP') and packet['UDP'].dport == glbp.GLBP_UDP_PORT
                and 'glbp' in user_var.protocol):
            glbp.glbp_scan_start(packet)

        if packet.haslayer(bgp.BGPOpen) and 'bgp' in user_var.protocol:
            if bgp.detect_if_vulnerable(packet):
                vulnerable_bgp_packet = BGP_PACKET()
                vulnerable_bgp_packet.set_data(*bgp.get_packet_data(packet), True)

                if not check_if_unique(vulnerable_bgp_packet, vulnerable_bgp_packets):
                    vulnerable_bgp_packets.append(vulnerable_bgp_packet)

        if (packet.haslayer(isis.ISIS_L1_LAN_Hello) or packet.haslayer(isis.ISIS_L2_LAN_Hello)) and 'isis' in user_var.protocol:
            if isis.detect_if_vulnerable(packet):
                vulnerable_isis_packet = ISIS_PACKET()
                vulnerable_isis_packet.set_data(*isis.get_packet_data(packet), True)

                if not check_if_unique(vulnerable_isis_packet, vulnerable_isis_packets):
                    vulnerable_isis_packets.append(vulnerable_isis_packet)

    detect_vulnerable_network_protocols(packet)

def start_scan():

    vulnerable = False

    # count=0 means "no packet-count limit" to scapy; combined with timeout the
    # scan runs for a fixed window instead of blocking until count packets
    # arrive. This matters for quiet unicast protocols like BGP, where a fixed
    # count can block indefinitely waiting for a packet that only crosses the
    # wire on session (re)establishment.
    sniff(iface=user_var.interface, prn=parent_start, store=0,
          count=user_var.count, timeout=user_var.scan_timeout)

    for v_packet in vulnerable_eigrp_packets:
        vulnerable = True
        print(Fore.CYAN + Style.BRIGHT + '[+]Detected a vulnerable EIGRP configuration for {}'.format(v_packet.source_ip))

    for v_packet in vulnerable_ospf_packets:
        vulnerable = True
        if v_packet.authtype == 2:
            print(Fore.CYAN + Style.BRIGHT + '[+]Detected a vulnerable OSPF configuration for {} but crypto authentication is being used'.format(v_packet.source_ip))
            print(Fore.YELLOW + Style.BRIGHT + '    [-]Recover the key with: --crack --interface {} --wordlist <file> (or --john <file> to export the hash)'.format(user_var.interface))
        else:
            print(Fore.CYAN + Style.BRIGHT + '[+]Detected a vulnerable OSPF configuration for {}'.format(v_packet.source_ip))

    for v_packet in vulnerable_rip_packets:
        vulnerable = True
        print(Fore.CYAN + Style.BRIGHT + '[+]Detected a vulnerable RIP configuration for {}'.format(v_packet.source_ip))

    for v_packet in vulnerable_vrrp_packets:
        vulnerable = True
        print(Fore.CYAN + Style.BRIGHT + '[+]Detected a vulnerable VRRP configuration for {}'.format(v_packet.source_ip))
    
    for v_packet in vulnerable_hsrp_packets:
        vulnerable = True
        print(Fore.CYAN + Style.BRIGHT + '[+]Detected a vulnerable HSRP configuration for {}'.format(v_packet.source_ip))

    for v_packet in vulnerable_bgp_packets:
        vulnerable = True
        print(Fore.CYAN + Style.BRIGHT + '[+]Detected an unauthenticated BGP speaker {} (AS {}, router-id {})'.format(v_packet.source_ip, v_packet.local_as, v_packet.bgp_id))
        likely_cni, reason = bgp.classify_bgp_speaker(v_packet.local_as)
        if likely_cni:
            print(Fore.MAGENTA + Style.BRIGHT + '    [k8s]Likely a Kubernetes/CNI node: {}. Its pod/service/LoadBalancer routes may be hijackable.'.format(reason))

    for v_packet in vulnerable_isis_packets:
        vulnerable = True
        print(Fore.CYAN + Style.BRIGHT + '[+]Detected a vulnerable IS-IS configuration for {} (system-id {}, L{}, area {})'.format(v_packet.source_ip, v_packet.system_id, v_packet.level, v_packet.area))

    for v_packet in vulnerable_glbp_packets:
        vulnerable = True
        print(Fore.CYAN + Style.BRIGHT + '[+]Detected a vulnerable GLBP Active gateway {} (group {}, priority {}, virtual IP {})'.format(v_packet.source_ip, v_packet.group, v_packet.priority, v_packet.virtual_ip))

    return vulnerable
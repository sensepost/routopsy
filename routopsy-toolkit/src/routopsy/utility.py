import subprocess
from pyroute2 import IPRoute
import ipaddress
import re
import socket
import netaddr
from routopsy.state import user_var

#This will keep a dictionary for all protocols and their equivalent filter in scapy.
#protocols = {'ospf':89, 'eigrp':88, 'vrrp':112}
protocols = ['ospf','eigrp','rip','vrrp','hsrp','bgp','isis','glbp']

# too lazy to write up the regex, whoever wrote this (https://www.regextester.com/99476), thank you
ip_cidr_regex = r'^(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])(\/([0-9]|[1-2][0-9]|3[0-2]))$'
ip_regex = r'^(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5]))$'


def _first_ipv4_addr(interface_name):
    """Return the first IPv4 (address, prefixlen) on an interface via pyroute2.

    Replaces netifaces (unmaintained C-ext); pyroute2 is already a dependency.
    """
    with IPRoute() as ip:
        idx = ip.link_lookup(ifname=interface_name)
        if not idx:
            raise ValueError('interface {} not found'.format(interface_name))
        addrs = ip.get_addr(index=idx[0], family=socket.AF_INET)
    if not addrs:
        raise ValueError('interface {} has no IPv4 address'.format(interface_name))
    return addrs[0].get_attr('IFA_ADDRESS'), addrs[0]['prefixlen']

def get_ip_address_from_interface(interface_name):
    return _first_ipv4_addr(interface_name)[0]

def get_mac_address_from_interface(interface_name):
    with IPRoute() as ip:
        idx = ip.link_lookup(ifname=interface_name)
        if not idx:
            raise ValueError('interface {} not found'.format(interface_name))
        link = ip.get_links(idx[0])[0]
    return link.get_attr('IFLA_ADDRESS')

def get_ip_netmask_from_interface(interface_name):
    # netifaces returned a dotted netmask (e.g. 255.255.255.0); keep that shape.
    prefixlen = _first_ipv4_addr(interface_name)[1]
    return str(ipaddress.IPv4Network('0.0.0.0/{}'.format(prefixlen)).netmask)

def netmask_to_cidr(netmask):
    return netaddr.IPAddress(netmask).netmask_bits()

# def get_default_gateway():
#     #return netifaces.gateways()['default'][netifaces.AF_INET][0]
#     # FIXME running routopsy breaks how we get default gateway
#     return "192.168.76.2"


def get_default_gateway():

    defaultGateway = ''
    ip = IPRoute()
    IPv4RoutesInMainRoutingTable = ip.get_routes(family=socket.AF_INET, table=254)

    for route in IPv4RoutesInMainRoutingTable:

        if route['dst_len'] == 0 and route.get_attr('RTA_DST') is None:
            # print('gateway {}'.format(route.get_attr('RTA_GATEWAY')))
            defaultGateway = route.get_attr('RTA_GATEWAY')

    return defaultGateway

def get_data_from_layer_two_and_three(packet):
    sourceMac = packet['Ethernet'].src
    sourceIP = packet['IP'].src
    destinationMac = packet['Ethernet'].dst
    destinationIP = packet['IP'].dst

    return sourceMac, sourceIP, destinationMac, destinationIP

def _run_iptables(action, table, chain, rule_args):
    """Add or remove one iptables rule via the system ``iptables`` binary.

    Routopsy used to drive iptables through python-iptables (libiptc), which
    only speaks to the legacy iptables backend. On nftables-based systems
    (Debian 11+, RHEL 8+, modern Docker) the live rules and Docker's
    DOCKER-USER chain live in the nft backend, so libiptc could not see them
    and insertion failed with "No chain/target/match by that name". Shelling
    out to ``iptables`` uses whichever backend the host selected (iptables-nft
    via the alternatives system), so rules land where Docker and the kernel
    actually look.

    ``action`` is 'insert' to add (-I) and anything else ('del'/'remove') to
    remove (-D). Removing a rule that is not present is treated as success so
    --clean is idempotent.
    """
    flag = '-I' if action == 'insert' else '-D'
    cmd = ['iptables']
    if table:
        cmd += ['-t', table]
    cmd += [flag, chain] + rule_args

    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        if action != 'insert':
            return
        raise RuntimeError('iptables command failed: {}\n{}'.format(
            ' '.join(cmd), result.stderr.strip()))


def iptablesSNAT(action, user_var):
    _run_iptables(action, 'nat', 'POSTROUTING',
                  ['-o', user_var.interface, '-j', 'MASQUERADE'])


def iptablesDNAT(action, user_var):
    our_ip = get_ip_address_from_interface(user_var.interface)

    # --redirect targets live in redirectaddresses; --redirect-local targets
    # live in redirect_local_ip_addresses. Both need the DNAT rule, so cover
    # both lists (one is empty for any given attack).
    redirect_targets = (user_var.redirectaddresses or []) + (user_var.redirect_local_ip_addresses or [])

    for cidr in redirect_targets:
        network = ipaddress.ip_network(cidr, strict=False)
        dst_range = '{}-{}'.format(network.network_address, network.broadcast_address)
        _run_iptables(action, 'nat', 'PREROUTING',
                      ['-m', 'iprange', '--dst-range', dst_range,
                       '-j', 'DNAT', '--to-destination', our_ip])


def iptablesFILTER(action, user_var):
    _run_iptables(action, 'filter', 'DOCKER-USER',
                  ['-o', user_var.interface, '-j', 'ACCEPT'])


def set_ipv4_forwarding(enabled):
    """Enable/disable host IPv4 forwarding.

    The DRP inject/redirect attacks (and especially the -local variants) rely on
    the attacker host forwarding intercepted traffic on to its real destination.
    Without forwarding the intercept black-holes. Previously only the HSRP path
    enabled this.
    """
    value = '1' if enabled else '0'
    subprocess.run(['sysctl', '-w', 'net.ipv4.ip_forward={}'.format(value)],
                   capture_output=True, text=True)


def deleteRoutes(cidr):

    for x in cidr:
        my_ip = ipaddress.ip_interface(x)
        ip_and_cidr = my_ip.with_prefixlen.split('/')
        ip = IPRoute()
        ip.route("delete", dst=ip_and_cidr[0], mask=int(ip_and_cidr[1]))


def getMainTableIPV4Routes():

    ip = IPRoute()
    gateway = []
    netwithcidr = []
    ipv4MainTableRoutes = ip.get_routes(family=socket.AF_INET, table=254)

    for route in ipv4MainTableRoutes:
        gateway.append(route.get_attr('RTA_GATEWAY'))
        netwithcidr.append(str(route.get_attr('RTA_DST')) + '/' + str(route['dst_len']))

    return netwithcidr, gateway


def editRoutes(cidr_network, gateway, action):

    ip = IPRoute()
    count = 0
    for x in cidr_network:

        try:
            my_ip = ipaddress.ip_interface(x)
            ip_and_cidr = my_ip.with_prefixlen.split('/')

            if gateway[count] is None:
                if action == 'add':
                    # print("adding None network {} mask {}".format(ip_and_cidr[0], ip_and_cidr[1]))
                    ip.route("add", dst=ip_and_cidr[0], mask=int(ip_and_cidr[1]))
                else:
                    # print("deleting None network {} mask {}".format(ip_and_cidr[0], ip_and_cidr[1]))
                    ip.route("delete", dst=ip_and_cidr[0], mask=int(ip_and_cidr[1]))

            else:
                if action == 'add':
                    # print("adding network {} mask {} gateway {}".format(ip_and_cidr[0], ip_and_cidr[1],\
                    # gateway[count]))
                    ip.route("add", dst=ip_and_cidr[0], mask=int(ip_and_cidr[1]), gateway=gateway[count])
                else:
                    # print("deleting network {} mask {} gateway {}".format(ip_and_cidr[0], ip_and_cidr[1],\
                    # gateway[count]))
                    ip.route("delete", dst=ip_and_cidr[0], mask=int(ip_and_cidr[1]), gateway=gateway[count])

        except Exception as exc:
            # Don't swallow KeyboardInterrupt/SystemExit, and surface the
            # actual error so a failed route op isn't silently labelled a bad IP.
            print('Could not {} route {}: {}'.format(action, x, exc))

        finally:
            count += 1

def edit_specific_route(destination, gateway, netmask, action):
    if action == 'del' or action == 'add':
        
        ip = IPRoute()
        ip.route(action, dst=destination, mask=int(netmask_to_cidr(netmask)), gateway=gateway)
    


def check_if_valid_ipaddress_with_cidr(ip_cidr):
    if re.match(ip_cidr_regex, ip_cidr):
        return True
    else:
        print('Invalid IP address provided: {}'.format(ip_cidr))
        return False

def check_if_valid_ipaddress(ip):
    if re.match(ip_regex, ip):
        return True
    else:
        return False

def check_if_interface_exists(interface_name):
    with IPRoute() as ip:
        return bool(ip.link_lookup(ifname=interface_name))

def compare_routing_tables(cidr, gateway, cidr2, gateway2):

    cidr_gateway_combo = list(zip(cidr, gateway))
    cidr_gateway_combo_2 = list(zip(cidr2, gateway2))

    return [[x for x in cidr_gateway_combo if x not in cidr_gateway_combo_2], [x for x in cidr_gateway_combo_2 \
                                                                               if x not in cidr_gateway_combo]]


def extract_hashes_from_ettercap_output():

    pattern = re.compile("OSPF-.*")

    # TODO could be a different path here

    for i, line in enumerate(open('/tmp/etter_hashes.txt')):
    # for i, line in enumerate(open('{}/etter_hashes.txt'.format(user_var.path))):
        for match in re.finditer(pattern, line):
            print(match.group())


def get_interface_netmask(interface):
    return get_ip_netmask_from_interface(interface)
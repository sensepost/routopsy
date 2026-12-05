class BGP_PACKET:
    def __init__(self):
        # - sourceMac       [0]
        # - sourceIP        [1]
        # - destinationMac  [2]
        # - destinationIP   [3]
        # - localAS         [4]  the peer's ASN (from the BGP OPEN my_as field)
        # - bgpId           [5]  the peer's BGP router-id
        # - holdTime        [6]
        # - version         [7]
        # - md5             [8]  True if a TCP-MD5 signature option was present
        self.source_mac = None
        self.source_ip = None
        self.destination_mac = None
        self.destination_ip = None
        self.local_as = None
        self.bgp_id = None
        self.hold_time = None
        self.version = None
        self.md5 = False
        self.vulnerable = False

    def set_data(self, source_mac, source_ip, destination_mac, destination_ip, local_as, bgp_id, hold_time, version, md5, vulnerable):
        self.source_mac = source_mac
        self.source_ip = source_ip
        self.destination_mac = destination_mac
        self.destination_ip = destination_ip
        self.local_as = local_as
        self.bgp_id = bgp_id
        self.hold_time = hold_time
        self.version = version
        self.md5 = md5
        self.vulnerable = vulnerable

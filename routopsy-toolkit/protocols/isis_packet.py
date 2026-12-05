class ISIS_PACKET:
    def __init__(self):
        # - sourceMac       [0]
        # - sourceIP        [1]  from the IP Interface Address TLV (132)
        # - destinationMac  [2]
        # - systemId        [3]  IS-IS source system ID (e.g. 1921.6800.1001)
        # - area            [4]  area address from the Area Addresses TLV (1)
        # - holdingTime     [5]
        # - level           [6]  1 or 2 (which LAN hello)
        # - authtype        [7]  None if no auth, else the IS-IS auth type
        # - authdata        [8]  cleartext password when authtype == 1
        self.source_mac = None
        self.source_ip = None
        self.destination_mac = None
        self.system_id = None
        self.area = None
        self.holding_time = None
        self.level = None
        self.authtype = None
        self.authdata = None
        self.vulnerable = False

    def set_data(self, source_mac, source_ip, destination_mac, system_id, area, holding_time, level, authtype, authdata, vulnerable):
        self.source_mac = source_mac
        self.source_ip = source_ip
        self.destination_mac = destination_mac
        self.system_id = system_id
        self.area = area
        self.holding_time = holding_time
        self.level = level
        self.authtype = authtype
        self.authdata = authdata
        self.vulnerable = vulnerable

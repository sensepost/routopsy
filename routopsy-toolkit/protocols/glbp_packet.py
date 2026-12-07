class GLBP_PACKET:
    def __init__(self):
        self.source_mac = None
        self.source_ip = None
        self.destination_mac = None
        self.destination_ip = None
        self.group = None
        self.owner_id = None          # sender's "owner" MAC from the GLBP header
        self.vg_state = None          # Active Virtual Gateway state (e.g. Active)
        self.priority = None          # AVG election priority
        self.hello_interval = None    # milliseconds
        self.hold_interval = None     # milliseconds
        self.virtual_ip = None        # the group's virtual IP (gateway clients use)
        self.authentication = None    # plaintext auth string, or None
        self.vulnerable = None

    def set_data(self, source_mac, source_ip, destination_mac, destination_ip,
                 group, owner_id, vg_state, priority, hello_interval,
                 hold_interval, virtual_ip, authentication, vulnerable):
        self.source_mac = source_mac
        self.source_ip = source_ip
        self.destination_mac = destination_mac
        self.destination_ip = destination_ip
        self.group = group
        self.owner_id = owner_id
        self.vg_state = vg_state
        self.priority = priority
        self.hello_interval = hello_interval
        self.hold_interval = hold_interval
        self.virtual_ip = virtual_ip
        self.authentication = authentication
        self.vulnerable = vulnerable

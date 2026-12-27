//! DHCPv4 client packet builder & option parser (RFC 2131).

pub const DHCP_CLIENT_PORT: u16 = 68;
pub const DHCP_SERVER_PORT: u16 = 67;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const DHCP_MSG_DISCOVER: u8 = 1;
pub const DHCP_MSG_OFFER: u8 = 2;
pub const DHCP_MSG_REQUEST: u8 = 3;
pub const DHCP_MSG_ACK: u8 = 5;

#[derive(Debug, Clone, Copy)]
pub struct DhcpLease {
    pub msg_type: u8,
    pub xid: u32,
    pub your_ip: [u8; 4],
    pub server_ip: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub router_ip: [u8; 4],
    pub dns_ip: [u8; 4],
    pub lease_secs: u32,
}

/// Builds a DHCPDISCOVER payload (`249` bytes) for automatic IPv4 configuration.
pub fn build_discover(mac: [u8; 6], xid: u32, out: &mut [u8]) -> Option<usize> {
    if out.len() < 260 {
        return None;
    }
    out[..260].fill(0);
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet
    out[2] = 6; // HLEN
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // Broadcast flag
    out[28..34].copy_from_slice(&mac);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Options: [53=DHCPDISCOVER(1)], [55=ParamReq(1,3,6)], [255=END]
    out[240] = 53;
    out[241] = 1;
    out[242] = DHCP_MSG_DISCOVER;
    out[243] = 55;
    out[244] = 3;
    out[245] = 1; // Subnet mask
    out[246] = 3; // Router
    out[247] = 6; // DNS
    out[248] = 255;
    Some(249)
}

/// Builds a DHCPREQUEST payload (`261` bytes) accepting a DHCPOFFER.
pub fn build_request(
    mac: [u8; 6],
    xid: u32,
    requested_ip: [u8; 4],
    server_ip: [u8; 4],
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < 270 {
        return None;
    }
    out[..270].fill(0);
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet
    out[2] = 6; // HLEN
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    out[28..34].copy_from_slice(&mac);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Options: [53=REQUEST(3)], [50=ReqIP], [54=ServerID], [55=ParamReq], [255=END]
    out[240] = 53;
    out[241] = 1;
    out[242] = DHCP_MSG_REQUEST;
    out[243] = 50;
    out[244] = 4;
    out[245..249].copy_from_slice(&requested_ip);
    out[249] = 54;
    out[250] = 4;
    out[251..255].copy_from_slice(&server_ip);
    out[255] = 55;
    out[256] = 3;
    out[257] = 1;
    out[258] = 3;
    out[259] = 6;
    out[260] = 255;
    Some(261)
}

/// Parses a DHCPOFFER / DHCPACK payload into a `DhcpLease`.
pub fn parse_offer_or_ack(pkt: &[u8]) -> Option<DhcpLease> {
    if pkt.len() < 244 || pkt[0] != 2 || pkt[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let mut lease = DhcpLease {
        msg_type: 0,
        xid: u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]),
        your_ip: [pkt[16], pkt[17], pkt[18], pkt[19]],
        server_ip: [pkt[20], pkt[21], pkt[22], pkt[23]],
        subnet_mask: [255, 255, 255, 0],
        router_ip: [0; 4],
        dns_ip: [0; 4],
        lease_secs: 3600,
    };

    let mut i = 240usize;
    while i < pkt.len() {
        let opt = pkt[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= pkt.len() {
            break;
        }
        let len = pkt[i + 1] as usize;
        if i + 2 + len > pkt.len() {
            break;
        }
        let val = &pkt[i + 2..i + 2 + len];
        match opt {
            1 if len == 4 => lease.subnet_mask.copy_from_slice(val),
            3 if len >= 4 => lease.router_ip.copy_from_slice(&val[..4]),
            6 if len >= 4 => lease.dns_ip.copy_from_slice(&val[..4]),
            51 if len == 4 => lease.lease_secs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]),
            53 if len == 1 => lease.msg_type = val[0],
            54 if len == 4 => lease.server_ip.copy_from_slice(val),
            _ => {}
        }
        i += 2 + len;
    }
    Some(lease)
}

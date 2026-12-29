//! RFC 1035 UDP DNS A-record query builder and response parser.

pub const DNS_PORT: u16 = 53;
pub const DNS_HEADER_LEN: usize = 12;
pub const DNS_TYPE_A: u16 = 1;
pub const DNS_CLASS_IN: u16 = 1;

const FLAG_QR: u16 = 0x8000;
const FLAG_RD: u16 = 0x0100;
const FLAG_RCODE_MASK: u16 = 0x000F;
const MAX_LABEL_LEN: usize = 63;
const MAX_QNAME_LEN: usize = 255;

/// Builds an RFC 1035 standard recursive DNS A-record query (`RD=1`, `QDCOUNT=1`).
///
/// Encodes `hostname` (e.g., `"example.com"` -> `\x07example\x03com\x00`) followed by
/// `QTYPE=1 (A)` and `QCLASS=1 (IN)`. Returns the total packet length written into `out`.
pub fn build_a_query(txid: u16, hostname: &str, out: &mut [u8]) -> Option<usize> {
    let trimmed = hostname.strip_suffix('.').unwrap_or(hostname);
    if trimmed.is_empty() || out.len() < DNS_HEADER_LEN {
        return None;
    }

    // 12-byte RFC 1035 header: ID, Flags (RD=1), QDCOUNT=1, AN/NS/AR=0.
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    out[2..4].copy_from_slice(&FLAG_RD.to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());

    let mut pos = DNS_HEADER_LEN;
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_LABEL_LEN {
            return None;
        }
        let next = pos.checked_add(1)?.checked_add(bytes.len())?;
        if next > out.len() || (next - DNS_HEADER_LEN) >= MAX_QNAME_LEN {
            return None;
        }
        out[pos] = bytes.len() as u8;
        out[pos + 1..next].copy_from_slice(bytes);
        pos = next;
    }

    // Root terminator (0x00) + QTYPE (2 bytes) + QCLASS (2 bytes).
    if pos.checked_add(5)? > out.len() {
        return None;
    }
    out[pos] = 0;
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    out[pos + 2..pos + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(pos + 4)
}

/// Skips an RFC 1035 domain name starting at `offset`, handling label compression
/// pointers (`0xC0`), and returns the byte offset immediately after the encoded name.
fn skip_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut labels_seen = 0usize;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        match len & 0xC0 {
            0xC0 => {
                // Compression pointer: 2 bytes ending the encoded name in-place.
                if pos + 1 >= pkt.len() {
                    return None;
                }
                let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
                if ptr >= pkt.len() {
                    return None;
                }
                return Some(pos + 2);
            }
            0x00 => {
                labels_seen += 1;
                if labels_seen > 128 {
                    return None;
                }
                pos = pos.checked_add(1)?.checked_add(len as usize)?;
                if pos > pkt.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

/// Parses an RFC 1035 DNS response packet and returns the first IPv4 A record (`[u8; 4]`).
///
/// Validates `QR=1`, `RCODE=0`, and `txid == expected_txid`, skips all question records
/// (handling label compression pointers), and scans answer records for the first entry
/// with `TYPE=1 (A)`, `CLASS=1 (IN)`, and `RDLENGTH=4`.
pub fn parse_a_response(pkt: &[u8], expected_txid: u16) -> Option<[u8; 4]> {
    if pkt.len() < DNS_HEADER_LEN {
        return None;
    }

    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return None;
    }

    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & FLAG_QR) == 0 || (flags & FLAG_RCODE_MASK) != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_name(pkt, pos)?;
        pos = pos.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        pos = skip_name(pkt, pos)?;
        if pos.checked_add(10)? > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;

        let rdata_end = pos.checked_add(rdlen)?;
        if rdata_end > pkt.len() {
            return None;
        }

        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlen == 4 {
            return Some([pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]]);
        }
        pos = rdata_end;
    }

    None
}

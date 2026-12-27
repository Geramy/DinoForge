//! IPv4 header encoder/parser, RFC 1071 Internet checksum, RFC 1624 incremental checksum update,
//! and ICMPv4 Echo (ping).

use core::sync::atomic::{AtomicU16, Ordering};

pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

static NEXT_IPV4_ID: AtomicU16 = AtomicU16::new(1);

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Verifies an IPv4 header checksum (RFC 1071): returns `true` iff version == 4, IHL >= 20,
/// slice covers full header, and one's-complement checksum over the header evaluates to `0`.
pub fn verify_ipv4_checksum(hdr: &[u8]) -> bool {
    if hdr.len() < 20 || (hdr[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((hdr[0] & 0x0F) as usize) * 4;
    if ihl < 20 || hdr.len() < ihl {
        return false;
    }
    internet_checksum(&hdr[..ihl]) == 0
}

pub fn transport_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += proto as u32;
    sum += l4.len() as u32;

    let mut i = 0;
    while i + 1 < l4.len() {
        sum += u16::from_be_bytes([l4[i], l4[i + 1]]) as u32;
        i += 2;
    }
    if i < l4.len() {
        sum += (l4[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 1624 incremental one's-complement checksum update when replacing a 16-bit big-endian word
/// `old_word` with `new_word`. For UDP (`is_udp == true`), preserves `0x0000` (checksum disabled)
/// and maps a computed `0x0000` result to `0xFFFF` per RFC 768.
#[inline]
pub fn rfc1624_adjust_u16(csum: u16, old_word: u16, new_word: u16, is_udp: bool) -> u16 {
    if is_udp && csum == 0 {
        return 0;
    }
    // ~HC' = ~HC + ~m + m' (Eq. 3 of RFC 1624)
    let mut sum = (!csum) as u32;
    sum += (!old_word) as u32;
    sum += new_word as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let updated = !(sum as u16);
    if is_udp && updated == 0 {
        0xFFFF
    } else {
        updated
    }
}

/// RFC 1624 incremental checksum update for replacing a 4-byte IPv4 address.
#[inline]
pub fn rfc1624_adjust_ip4(csum: u16, old_ip: [u8; 4], new_ip: [u8; 4], is_udp: bool) -> u16 {
    let old_hi = u16::from_be_bytes([old_ip[0], old_ip[1]]);
    let old_lo = u16::from_be_bytes([old_ip[2], old_ip[3]]);
    let new_hi = u16::from_be_bytes([new_ip[0], new_ip[1]]);
    let new_lo = u16::from_be_bytes([new_ip[2], new_ip[3]]);
    let mid = rfc1624_adjust_u16(csum, old_hi, new_hi, is_udp);
    rfc1624_adjust_u16(mid, old_lo, new_lo, is_udp)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub proto: u8,
    pub total_len: u16,
    pub ihl_bytes: usize,
    pub id: u16,
    pub ttl: u8,
}

impl Ipv4Header {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 20 || (data[0] >> 4) != 4 {
            return None;
        }
        let ihl_bytes = ((data[0] & 0x0F) as usize) * 4;
        if ihl_bytes < 20 || data.len() < ihl_bytes {
            return None;
        }
        if !verify_ipv4_checksum(&data[..ihl_bytes]) {
            return None;
        }
        let total_len = u16::from_be_bytes([data[2], data[3]]);
        if (total_len as usize) < ihl_bytes {
            return None;
        }
        let mut src = [0u8; 4];
        let mut dst = [0u8; 4];
        src.copy_from_slice(&data[12..16]);
        dst.copy_from_slice(&data[16..20]);
        Some(Self {
            src,
            dst,
            proto: data[9],
            total_len,
            ihl_bytes,
            id: u16::from_be_bytes([data[4], data[5]]),
            ttl: data[8],
        })
    }

    pub fn write(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        payload_len: usize,
        out: &mut [u8],
    ) -> Option<usize> {
        if out.len() < 20 {
            return None;
        }
        let total = (20 + payload_len) as u16;
        let id = NEXT_IPV4_ID.fetch_add(1, Ordering::Relaxed);
        out[0] = 0x45;
        out[1] = 0;
        out[2..4].copy_from_slice(&total.to_be_bytes());
        out[4..6].copy_from_slice(&id.to_be_bytes());
        out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        out[8] = 64; // TTL
        out[9] = proto;
        out[10..12].copy_from_slice(&0u16.to_be_bytes());
        out[12..16].copy_from_slice(&src);
        out[16..20].copy_from_slice(&dst);
        let csum = internet_checksum(&out[..20]);
        out[10..12].copy_from_slice(&csum.to_be_bytes());
        Some(20)
    }
}

/// Builds an ICMPv4 Echo Request (type=8) or Echo Reply (type=0).
pub fn build_icmp_echo(
    is_reply: bool,
    id: u16,
    seq: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = 8 + payload.len();
    if out.len() < total {
        return None;
    }
    out[0] = if is_reply { 0 } else { 8 };
    out[1] = 0;
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..6].copy_from_slice(&id.to_be_bytes());
    out[6..8].copy_from_slice(&seq.to_be_bytes());
    out[8..total].copy_from_slice(payload);
    let csum = internet_checksum(&out[..total]);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_checksum_verification_and_incrementing_id() {
        let mut buf1 = [0u8; 40];
        let mut buf2 = [0u8; 40];
        assert_eq!(
            Ipv4Header::write([10, 0, 2, 15], [10, 0, 2, 2], IP_PROTO_UDP, 16, &mut buf1),
            Some(20)
        );
        assert_eq!(
            Ipv4Header::write([10, 0, 2, 15], [10, 0, 2, 2], IP_PROTO_UDP, 16, &mut buf2),
            Some(20)
        );

        assert!(verify_ipv4_checksum(&buf1[..20]));
        let h1 = Ipv4Header::parse(&buf1[..36]).expect("valid ipv4 header");
        let h2 = Ipv4Header::parse(&buf2[..36]).expect("valid ipv4 header");
        assert_eq!(h2.id, h1.id.wrapping_add(1));
        assert_eq!(h1.ttl, 64);

        // Corrupt a byte in header -> checksum verification MUST reject it!
        buf1[19] ^= 0x01;
        assert!(!verify_ipv4_checksum(&buf1[..20]));
        assert!(Ipv4Header::parse(&buf1[..36]).is_none());
    }

    #[test]
    fn rfc1624_incremental_update_matches_full_recompute() {
        let old_src = [10, 0, 0, 10];
        let new_src = [203, 0, 113, 77];
        let dst = [172, 16, 1, 9];
        let mut tcp = [0u8; 24];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[20..24].copy_from_slice(b"TEST");
        let orig_csum = transport_checksum(old_src, dst, IP_PROTO_TCP, &tcp);
        tcp[16..18].copy_from_slice(&orig_csum.to_be_bytes());

        // Rewrite src IP + src port incrementally
        let mut inc = rfc1624_adjust_ip4(orig_csum, old_src, new_src, false);
        inc = rfc1624_adjust_u16(inc, 40000, 60000, false);

        tcp[0..2].copy_from_slice(&60000u16.to_be_bytes());
        tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
        let full = transport_checksum(new_src, dst, IP_PROTO_TCP, &tcp);
        assert_eq!(inc, full);
    }
}

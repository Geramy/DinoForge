//! TCP/UDP wire-header constants, option encoding/parsing, checksum helpers, and sequence math.

use crate::ipv4_icmp::{IP_PROTO_TCP, IP_PROTO_UDP, transport_checksum};

pub const TCP_FIN: u8 = 1 << 0;
pub const TCP_SYN: u8 = 1 << 1;
pub const TCP_RST: u8 = 1 << 2;
pub const TCP_PSH: u8 = 1 << 3;
pub const TCP_ACK: u8 = 1 << 4;

pub const DEFAULT_MSS: u16 = 1460;
pub const DEFAULT_RCV_WND: u16 = 65535;
pub const INITIAL_RTO_NS: u64 = 1_000_000_000; // 1.0s per RFC 6298
pub const MIN_RTO_NS: u64 = 200_000_000; // 200ms
pub const MAX_RTO_NS: u64 = 60_000_000_000; // 60s
pub const TIME_WAIT_2MSL_NS: u64 = 2_000_000_000; // 2s kernel 2MSL default
pub const MAX_RETX_RETRIES: u8 = 5;
pub const DEFAULT_KEEPALIVE_IDLE_NS: u64 = 60_000_000_000; // 60s
pub const RETX_QUEUE_CAP: usize = 4;
pub const RETX_MAX_PAYLOAD: usize = 1460;

/// Live TCP timer, keepalive, and congestion-control configuration swept from `SysConfigBlob`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpTimerConfig {
    pub initial_rto_ns: u64,
    pub min_rto_ns: u64,
    pub max_rto_ns: u64,
    pub time_wait_2msl_ns: u64,
    pub max_retx_retries: u8,
    pub keepalive_enabled: bool,
    pub keepalive_idle_ns: u64,
    pub ecn_enabled: bool,
}

impl TcpTimerConfig {
    pub const fn default_kernel() -> Self {
        Self {
            initial_rto_ns: INITIAL_RTO_NS,
            min_rto_ns: MIN_RTO_NS,
            max_rto_ns: MAX_RTO_NS,
            time_wait_2msl_ns: TIME_WAIT_2MSL_NS,
            max_retx_retries: MAX_RETX_RETRIES,
            keepalive_enabled: false,
            keepalive_idle_ns: DEFAULT_KEEPALIVE_IDLE_NS,
            ecn_enabled: false,
        }
    }
}

#[inline]
pub const fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
pub const fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
pub const fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
pub const fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

pub fn build_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = 8 + payload.len();
    if out.len() < total {
        return None;
    }
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..6].copy_from_slice(&(total as u16).to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..total].copy_from_slice(payload);
    let csum = transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &out[..total]);
    out[6..8].copy_from_slice(&(if csum == 0 { 0xFFFF } else { csum }).to_be_bytes());
    Some(total)
}

/// Verifies a UDP checksum (returns `true` if checksum == 0 per RFC 768 optional checksum, or valid).
pub fn verify_udp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], raw: &[u8]) -> bool {
    if raw.len() < 8 {
        return false;
    }
    let stored = u16::from_be_bytes([raw[6], raw[7]]);
    if stored == 0 {
        return true;
    }
    transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, raw) == 0
}

/// Verifies a TCP segment checksum against the IPv4 pseudo-header (RFC 9293 §3.1).
pub fn verify_tcp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], raw: &[u8]) -> bool {
    if raw.len() < 20 {
        return false;
    }
    transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, raw) == 0
}

/// Full RFC 793 / RFC 9293 11-state TCP connection state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    TimeWait,
    CloseWait,
    LastAck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub payload_off: usize,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
}

impl TcpSegment {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 20 {
            return None;
        }
        let hdr_len = ((data[12] >> 4) as usize) * 4;
        if hdr_len < 20 || data.len() < hdr_len {
            return None;
        }
        let mut mss = None;
        let mut wscale = None;

        // Parse TCP header options (Kind 0 = EOL, Kind 1 = NOP, Kind 2 = MSS, Kind 3 = WSCALE)
        let mut i = 20usize;
        while i < hdr_len {
            let kind = data[i];
            match kind {
                0 => break, // End of Option List
                1 => i += 1, // NOP
                _ => {
                    if i + 1 >= hdr_len {
                        break;
                    }
                    let opt_len = data[i + 1] as usize;
                    if opt_len < 2 || i + opt_len > hdr_len {
                        break;
                    }
                    match kind {
                        2 if opt_len == 4 => {
                            mss = Some(u16::from_be_bytes([data[i + 2], data[i + 3]]));
                        }
                        3 if opt_len == 3 => {
                            // RFC 7323 caps shift count at 14
                            wscale = Some(data[i + 2].min(14));
                        }
                        _ => {}
                    }
                    i += opt_len;
                }
            }
        }

        Some(Self {
            src_port: u16::from_be_bytes([data[0], data[1]]),
            dst_port: u16::from_be_bytes([data[2], data[3]]),
            seq: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
            ack: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
            flags: data[13],
            window: u16::from_be_bytes([data[14], data[15]]),
            checksum: u16::from_be_bytes([data[16], data[17]]),
            payload_off: hdr_len,
            mss,
            wscale,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        Self::build_with_options(
            src_ip, dst_ip, src_port, dst_port, seq, ack, flags, window, None, None, payload, out,
        )
    }

    /// Builds a TCP segment with optional MSS and WSCALE options (padded to 32-bit boundary).
    #[allow(clippy::too_many_arguments)]
    pub fn build_with_options(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        mss: Option<u16>,
        wscale: Option<u8>,
        payload: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        let mut opts = [0u8; 12];
        let mut opt_len = 0usize;
        if let Some(m) = mss {
            opts[opt_len] = 2;
            opts[opt_len + 1] = 4;
            opts[opt_len + 2..opt_len + 4].copy_from_slice(&m.to_be_bytes());
            opt_len += 4;
        }
        if let Some(ws) = wscale {
            opts[opt_len] = 1; // NOP for 4-byte alignment
            opts[opt_len + 1] = 3;
            opts[opt_len + 2] = 3;
            opts[opt_len + 3] = ws.min(14);
            opt_len += 4;
        }
        let hdr_len = 20 + opt_len;
        let total = hdr_len + payload.len();
        if out.len() < total {
            return None;
        }
        out[0..2].copy_from_slice(&src_port.to_be_bytes());
        out[2..4].copy_from_slice(&dst_port.to_be_bytes());
        out[4..8].copy_from_slice(&seq.to_be_bytes());
        out[8..12].copy_from_slice(&ack.to_be_bytes());
        out[12] = ((hdr_len / 4) as u8) << 4;
        out[13] = flags;
        out[14..16].copy_from_slice(&window.to_be_bytes());
        out[16..18].copy_from_slice(&0u16.to_be_bytes());
        out[18..20].copy_from_slice(&0u16.to_be_bytes());
        if opt_len > 0 {
            out[20..hdr_len].copy_from_slice(&opts[..opt_len]);
        }
        out[hdr_len..total].copy_from_slice(payload);
        let csum = transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, &out[..total]);
        out[16..18].copy_from_slice(&csum.to_be_bytes());
        Some(total)
    }
}

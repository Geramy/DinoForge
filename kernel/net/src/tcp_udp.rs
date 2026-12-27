//! UDP datagram helpers and full RFC 793/9293 11-state TCP state machine with:
//! - Strict wrapping sequence-number & ACK validation
//! - Incoming TCP checksum verification
//! - MSS & Window Scale (WSCALE) option encoding/parsing
//! - Sliding window & AIMD congestion control (`cwnd`, `ssthresh`, fast retransmit)
//! - Retransmission queue & Jacobson/Karels RTO timer (`poll_retransmit(now_ns, out)`)
//! - Active `close()` sending FIN through `FinWait1 -> FinWait2 -> TimeWait -> Closed`

use crate::ipv4_icmp::{IP_PROTO_TCP, IP_PROTO_UDP, transport_checksum};

pub const TCP_FIN: u8 = 1 << 0;
pub const TCP_SYN: u8 = 1 << 1;
pub const TCP_RST: u8 = 1 << 2;
pub const TCP_PSH: u8 = 1 << 3;
pub const TCP_ACK: u8 = 1 << 4;

pub const DEFAULT_MSS: u16 = 1460;
pub const DEFAULT_RCV_WND: u16 = 65535;
pub const INITIAL_RTO_NS: u64 = 1_000_000_000; // 1.0s per RFC 6298
pub const MIN_RTO_NS: u64 = 200_000_000;       // 200ms
pub const MAX_RTO_NS: u64 = 60_000_000_000;    // 60s
pub const TIME_WAIT_2MSL_NS: u64 = 2_000_000_000; // 2s kernel 2MSL default
pub const MAX_RETX_RETRIES: u8 = 5;
pub const RETX_QUEUE_CAP: usize = 4;
pub const RETX_MAX_PAYLOAD: usize = 1460;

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

#[derive(Clone, Copy)]
struct RetxEntry {
    active: bool,
    seq: u32,
    seq_len: u32,
    flags: u8,
    payload: [u8; RETX_MAX_PAYLOAD],
    payload_len: u16,
    sent_ns: u64,
    retries: u8,
}

impl RetxEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            seq: 0,
            seq_len: 0,
            flags: 0,
            payload: [0; RETX_MAX_PAYLOAD],
            payload_len: 0,
            sent_ns: 0,
            retries: 0,
        }
    }
}

pub struct TcpConnection {
    pub local_ip: [u8; 4],
    pub remote_ip: [u8; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub state: TcpState,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub snd_wnd: u32,
    pub rcv_wnd: u16,
    pub peer_mss: u16,
    pub snd_wscale: u8,
    pub rcv_wscale: u8,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub rto_ns: u64,
    srtt_ns: u64,
    rttvar_ns: u64,
    dup_acks: u8,
    last_now_ns: u64,
    time_wait_deadline_ns: u64,
    retx: [RetxEntry; RETX_QUEUE_CAP],
}

impl TcpConnection {
    pub const fn new(
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
        isn: u32,
    ) -> Self {
        Self {
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            state: TcpState::Closed,
            snd_una: isn,
            snd_nxt: isn,
            rcv_nxt: 0,
            snd_wnd: DEFAULT_RCV_WND as u32,
            rcv_wnd: DEFAULT_RCV_WND,
            peer_mss: DEFAULT_MSS,
            snd_wscale: 0,
            rcv_wscale: 0,
            cwnd: (DEFAULT_MSS as u32) * 4,
            ssthresh: 65535,
            rto_ns: INITIAL_RTO_NS,
            srtt_ns: 0,
            rttvar_ns: 0,
            dup_acks: 0,
            last_now_ns: 0,
            time_wait_deadline_ns: 0,
            retx: [const { RetxEntry::empty() }; RETX_QUEUE_CAP],
        }
    }

    pub fn listen(&mut self) {
        self.state = TcpState::Listen;
    }

    /// Current bytes in flight (sent but not yet acknowledged).
    pub fn bytes_in_flight(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }

    /// Remaining usable send window (`min(snd_wnd, cwnd) - bytes_in_flight`).
    pub fn available_send_window(&self) -> usize {
        let eff = self.snd_wnd.min(self.cwnd);
        eff.saturating_sub(self.bytes_in_flight()) as usize
    }

    /// Number of unacknowledged segments currently queued for retransmission.
    pub fn retx_queue_len(&self) -> usize {
        self.retx.iter().filter(|e| e.active).count()
    }

    fn enqueue_retx(&mut self, seq: u32, seq_len: u32, flags: u8, payload: &[u8]) {
        let copy_len = payload.len().min(RETX_MAX_PAYLOAD);
        for slot in self.retx.iter_mut() {
            if !slot.active {
                slot.active = true;
                slot.seq = seq;
                slot.seq_len = seq_len;
                slot.flags = flags;
                slot.payload[..copy_len].copy_from_slice(&payload[..copy_len]);
                slot.payload_len = copy_len as u16;
                slot.sent_ns = self.last_now_ns;
                slot.retries = 0;
                return;
            }
        }
    }

    fn update_rtt(&mut self, sample_ns: u64) {
        if sample_ns == 0 {
            return;
        }
        if self.srtt_ns == 0 {
            self.srtt_ns = sample_ns;
            self.rttvar_ns = sample_ns / 2;
        } else {
            let diff = self.srtt_ns.abs_diff(sample_ns);
            self.rttvar_ns = (3 * self.rttvar_ns + diff) / 4;
            self.srtt_ns = (7 * self.srtt_ns + sample_ns) / 8;
        }
        self.rto_ns = (self.srtt_ns + 4 * self.rttvar_ns).clamp(MIN_RTO_NS, MAX_RTO_NS);
    }

    fn process_ack_progress(&mut self, ack: u32, raw_window: u16) {
        self.snd_wnd = (raw_window as u32) << (self.snd_wscale as u32);
        if seq_gt(ack, self.snd_una) && seq_le(ack, self.snd_nxt) {
            let acked = ack.wrapping_sub(self.snd_una);
            self.snd_una = ack;
            self.dup_acks = 0;

            // AIMD congestion control: Slow Start (cwnd < ssthresh) vs Congestion Avoidance
            let mss = self.peer_mss.max(536) as u32;
            if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(acked).min(1 << 20);
            } else {
                let inc = (mss * mss) / self.cwnd.max(1);
                self.cwnd = self.cwnd.saturating_add(inc.max(1)).min(1 << 20);
            }

            // Retire fully acknowledged segments from the retransmission queue
            let now = self.last_now_ns;
            let mut rtt_sample = 0u64;
            for slot in self.retx.iter_mut() {
                if slot.active {
                    let end_seq = slot.seq.wrapping_add(slot.seq_len);
                    if seq_le(end_seq, self.snd_una) {
                        if slot.retries == 0 && now > slot.sent_ns {
                            rtt_sample = now - slot.sent_ns;
                        }
                        slot.active = false;
                    }
                }
            }
            if rtt_sample > 0 {
                self.update_rtt(rtt_sample);
            }
        } else if ack == self.snd_una && self.bytes_in_flight() > 0 {
            // Duplicate ACK -> RFC 5681 Fast Retransmit / Fast Recovery on 3 dup ACKs
            self.dup_acks = self.dup_acks.saturating_add(1);
            if self.dup_acks == 3 {
                let mss = self.peer_mss.max(536) as u32;
                self.ssthresh = (self.cwnd / 2).max(2 * mss);
                self.cwnd = self.ssthresh.saturating_add(3 * mss);
            }
        }
    }

    pub fn connect_syn(&mut self, out: &mut [u8]) -> Option<usize> {
        self.rcv_wscale = 4;
        let use_opts = out.len() >= 28;
        let n = if use_opts {
            TcpSegment::build_with_options(
                self.local_ip,
                self.remote_ip,
                self.local_port,
                self.remote_port,
                self.snd_nxt,
                0,
                TCP_SYN,
                self.rcv_wnd,
                Some(DEFAULT_MSS),
                Some(self.rcv_wscale),
                &[],
                out,
            )?
        } else {
            TcpSegment::build(
                self.local_ip,
                self.remote_ip,
                self.local_port,
                self.remote_port,
                self.snd_nxt,
                0,
                TCP_SYN,
                self.rcv_wnd,
                &[],
                out,
            )?
        };
        let seq = self.snd_nxt;
        self.snd_una = seq;
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        self.enqueue_retx(seq, 1, TCP_SYN, &[]);
        self.state = TcpState::SynSent;
        Some(n)
    }

    /// Initiates an active TCP close (sending FIN+ACK):
    /// - `Established -> FinWait1`
    /// - `CloseWait -> LastAck`
    /// - `Listen | SynSent -> Closed`
    pub fn close(&mut self, out: &mut [u8]) -> Option<usize> {
        match self.state {
            TcpState::Established | TcpState::CloseWait => {
                let seq = self.snd_nxt;
                let n = TcpSegment::build(
                    self.local_ip,
                    self.remote_ip,
                    self.local_port,
                    self.remote_port,
                    seq,
                    self.rcv_nxt,
                    TCP_FIN | TCP_ACK,
                    self.rcv_wnd,
                    &[],
                    out,
                )?;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.enqueue_retx(seq, 1, TCP_FIN | TCP_ACK, &[]);
                self.state = if self.state == TcpState::Established {
                    TcpState::FinWait1
                } else {
                    TcpState::LastAck
                };
                Some(n)
            }
            TcpState::Listen | TcpState::SynSent => {
                self.state = TcpState::Closed;
                None
            }
            _ => None,
        }
    }

    /// Processes an incoming TCP segment from an explicit `src_ip` (useful for wildcard listeners
    /// where `remote_ip` starts as `0.0.0.0`) with mandatory TCP checksum verification.
    pub fn on_segment_from(
        &mut self,
        src_ip: [u8; 4],
        raw: &[u8],
        reply_out: &mut [u8],
    ) -> Option<usize> {
        if !verify_tcp_checksum(src_ip, self.local_ip, raw) {
            return None;
        }
        if self.state == TcpState::Listen && self.remote_ip == [0; 4] {
            self.remote_ip = src_ip;
        }
        self.on_segment_verified(raw, reply_out)
    }

    /// Processes an incoming TCP segment (verifying TCP checksum whenever `remote_ip != 0.0.0.0`)
    /// and optionally emits a reply segment into `reply_out`.
    pub fn on_segment(&mut self, raw: &[u8], reply_out: &mut [u8]) -> Option<usize> {
        if self.remote_ip != [0; 4] && !verify_tcp_checksum(self.remote_ip, self.local_ip, raw) {
            return None;
        }
        self.on_segment_verified(raw, reply_out)
    }

    fn on_segment_verified(&mut self, raw: &[u8], reply_out: &mut [u8]) -> Option<usize> {
        let seg = TcpSegment::parse(raw)?;
        let payload = &raw[seg.payload_off..];

        // Global RST handling (RFC 9293 §3.10.7)
        if (seg.flags & TCP_RST) != 0 {
            if self.state != TcpState::Listen && self.state != TcpState::Closed {
                let rst_ok = if self.state == TcpState::SynSent {
                    (seg.flags & TCP_ACK) != 0 && seg.ack == self.snd_nxt
                } else {
                    seg.seq == self.rcv_nxt
                        || seq_ge(seg.seq, self.rcv_nxt)
                            && seq_lt(seg.seq, self.rcv_nxt.wrapping_add(self.rcv_wnd as u32))
                };
                if rst_ok {
                    self.state = TcpState::Closed;
                    for slot in self.retx.iter_mut() {
                        slot.active = false;
                    }
                }
            }
            return None;
        }

        match self.state {
            TcpState::Closed => None,

            TcpState::Listen => {
                if (seg.flags & TCP_SYN) == 0 || (seg.flags & TCP_ACK) != 0 {
                    return None;
                }
                self.remote_port = seg.src_port;
                self.rcv_nxt = seg.seq.wrapping_add(1);
                if let Some(m) = seg.mss {
                    self.peer_mss = m.clamp(536, DEFAULT_MSS);
                }
                if let Some(ws) = seg.wscale {
                    self.snd_wscale = ws;
                    self.rcv_wscale = 4;
                }
                self.snd_wnd = (seg.window as u32) << (self.snd_wscale as u32);
                let seq = self.snd_nxt;
                let n = if reply_out.len() >= 28 {
                    TcpSegment::build_with_options(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        seq,
                        self.rcv_nxt,
                        TCP_SYN | TCP_ACK,
                        self.rcv_wnd,
                        Some(DEFAULT_MSS),
                        if seg.wscale.is_some() {
                            Some(self.rcv_wscale)
                        } else {
                            None
                        },
                        &[],
                        reply_out,
                    )?
                } else {
                    TcpSegment::build(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        seq,
                        self.rcv_nxt,
                        TCP_SYN | TCP_ACK,
                        self.rcv_wnd,
                        &[],
                        reply_out,
                    )?
                };
                self.snd_una = seq;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.enqueue_retx(seq, 1, TCP_SYN | TCP_ACK, &[]);
                self.state = TcpState::SynReceived;
                Some(n)
            }

            TcpState::SynSent => {
                if (seg.flags & TCP_ACK) != 0 && seg.ack != self.snd_nxt {
                    // Unacceptable ACK in SynSent -> ignore / reject
                    return None;
                }
                if (seg.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) {
                    if let Some(m) = seg.mss {
                        self.peer_mss = m.clamp(536, DEFAULT_MSS);
                    }
                    if let Some(ws) = seg.wscale {
                        self.snd_wscale = ws;
                    } else {
                        self.rcv_wscale = 0;
                    }
                    self.rcv_nxt = seg.seq.wrapping_add(1);
                    self.process_ack_progress(seg.ack, seg.window);
                    self.state = TcpState::Established;
                    TcpSegment::build(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        self.snd_nxt,
                        self.rcv_nxt,
                        TCP_ACK,
                        self.rcv_wnd,
                        &[],
                        reply_out,
                    )
                } else if (seg.flags & TCP_SYN) != 0 {
                    // Simultaneous open (RFC 9293 §3.10.7.3)
                    self.rcv_nxt = seg.seq.wrapping_add(1);
                    self.state = TcpState::SynReceived;
                    TcpSegment::build(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        self.snd_una,
                        self.rcv_nxt,
                        TCP_SYN | TCP_ACK,
                        self.rcv_wnd,
                        &[],
                        reply_out,
                    )
                } else {
                    None
                }
            }

            TcpState::SynReceived => {
                if (seg.flags & TCP_ACK) != 0 && seg.ack == self.snd_nxt {
                    self.process_ack_progress(seg.ack, seg.window);
                    self.state = TcpState::Established;
                }
                None
            }

            TcpState::Established => {
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                }

                // Sequence-number validation for incoming payload / FIN
                let has_data = !payload.is_empty();
                let has_fin = (seg.flags & TCP_FIN) != 0;

                if (has_data || has_fin) && seg.seq != self.rcv_nxt {
                    // Out-of-order or duplicate segment: emit duplicate ACK for expected rcv_nxt
                    return TcpSegment::build(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        self.snd_nxt,
                        self.rcv_nxt,
                        TCP_ACK,
                        self.rcv_wnd,
                        &[],
                        reply_out,
                    );
                }

                if has_data {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                }
                if has_fin {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    self.state = TcpState::CloseWait;
                }
                if has_data || has_fin {
                    return TcpSegment::build(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        self.snd_nxt,
                        self.rcv_nxt,
                        TCP_ACK,
                        self.rcv_wnd,
                        &[],
                        reply_out,
                    );
                }
                None
            }

            TcpState::FinWait1 => {
                let mut fin_acked = false;
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                    fin_acked = self.snd_una == self.snd_nxt;
                }
                let mut need_ack = false;
                if !payload.is_empty() && seg.seq == self.rcv_nxt {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                    need_ack = true;
                }
                let got_fin = (seg.flags & TCP_FIN) != 0
                    && seg.seq.wrapping_add(payload.len() as u32) == self.rcv_nxt;
                if got_fin {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    need_ack = true;
                    if fin_acked {
                        self.state = TcpState::TimeWait;
                        self.time_wait_deadline_ns =
                            self.last_now_ns.saturating_add(TIME_WAIT_2MSL_NS);
                    } else {
                        self.state = TcpState::Closing;
                    }
                } else if fin_acked {
                    self.state = TcpState::FinWait2;
                }

                if need_ack {
                    TcpSegment::build(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        self.snd_nxt,
                        self.rcv_nxt,
                        TCP_ACK,
                        self.rcv_wnd,
                        &[],
                        reply_out,
                    )
                } else {
                    None
                }
            }

            TcpState::FinWait2 => {
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                }
                let mut need_ack = false;
                if !payload.is_empty() && seg.seq == self.rcv_nxt {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                    need_ack = true;
                }
                if (seg.flags & TCP_FIN) != 0
                    && seg.seq.wrapping_add(payload.len() as u32) == self.rcv_nxt
                {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    self.state = TcpState::TimeWait;
                    self.time_wait_deadline_ns =
                        self.last_now_ns.saturating_add(TIME_WAIT_2MSL_NS);
                    need_ack = true;
                }
                if need_ack {
                    TcpSegment::build(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        self.snd_nxt,
                        self.rcv_nxt,
                        TCP_ACK,
                        self.rcv_wnd,
                        &[],
                        reply_out,
                    )
                } else {
                    None
                }
            }

            TcpState::Closing => {
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                    if self.snd_una == self.snd_nxt {
                        self.state = TcpState::TimeWait;
                        self.time_wait_deadline_ns =
                            self.last_now_ns.saturating_add(TIME_WAIT_2MSL_NS);
                    }
                }
                None
            }

            TcpState::CloseWait => {
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                }
                None
            }

            TcpState::LastAck => {
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                    if self.snd_una == self.snd_nxt {
                        self.state = TcpState::Closed;
                    }
                }
                None
            }

            TcpState::TimeWait => {
                // Re-ACK retransmitted FIN while in TimeWait
                if (seg.flags & TCP_FIN) != 0 {
                    self.time_wait_deadline_ns =
                        self.last_now_ns.saturating_add(TIME_WAIT_2MSL_NS);
                    return TcpSegment::build(
                        self.local_ip,
                        self.remote_ip,
                        self.local_port,
                        self.remote_port,
                        self.snd_nxt,
                        self.rcv_nxt,
                        TCP_ACK,
                        self.rcv_wnd,
                        &[],
                        reply_out,
                    );
                }
                None
            }
        }
    }

    pub fn send_data(&mut self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        if (self.state != TcpState::Established && self.state != TcpState::CloseWait)
            || data.is_empty()
        {
            return None;
        }
        let max_chunk = (self.peer_mss as usize)
            .min(self.available_send_window())
            .min(RETX_MAX_PAYLOAD);
        if max_chunk == 0 {
            return None;
        }
        let chunk = &data[..data.len().min(max_chunk)];
        let seq = self.snd_nxt;
        let n = TcpSegment::build(
            self.local_ip,
            self.remote_ip,
            self.local_port,
            self.remote_port,
            seq,
            self.rcv_nxt,
            TCP_PSH | TCP_ACK,
            self.rcv_wnd,
            chunk,
            out,
        )?;
        self.snd_nxt = self.snd_nxt.wrapping_add(chunk.len() as u32);
        self.enqueue_retx(seq, chunk.len() as u32, TCP_PSH | TCP_ACK, chunk);
        Some(n)
    }

    /// Drives the TCP retransmission timer (RTO) and `TimeWait` 2MSL timer.
    /// Returns `Some(len)` containing a rebuilt retransmission segment if any unacked segment timed out.
    pub fn poll_retransmit(&mut self, now_ns: u64, out: &mut [u8]) -> Option<usize> {
        self.last_now_ns = now_ns;

        if self.state == TcpState::TimeWait {
            if now_ns >= self.time_wait_deadline_ns {
                self.state = TcpState::Closed;
            }
            return None;
        }

        // Find oldest expired entry in retransmission queue
        let mut best_idx: Option<usize> = None;
        for (idx, slot) in self.retx.iter().enumerate() {
            if slot.active && now_ns.saturating_sub(slot.sent_ns) >= self.rto_ns {
                if best_idx.is_none_or(|b| seq_lt(slot.seq, self.retx[b].seq)) {
                    best_idx = Some(idx);
                }
            }
        }

        let idx = best_idx?;
        if self.retx[idx].retries >= MAX_RETX_RETRIES {
            // Exhausted retries -> abort connection cleanly
            self.state = TcpState::Closed;
            for slot in self.retx.iter_mut() {
                slot.active = false;
            }
            return None;
        }

        // Exponential RTO backoff + AIMD congestion window collapse (RFC 5681)
        let mss = self.peer_mss.max(536) as u32;
        self.ssthresh = (self.cwnd / 2).max(2 * mss);
        self.cwnd = mss;
        self.rto_ns = self.rto_ns.saturating_mul(2).min(MAX_RTO_NS);
        self.dup_acks = 0;

        self.retx[idx].retries += 1;
        self.retx[idx].sent_ns = now_ns;
        let seq = self.retx[idx].seq;
        let flags = self.retx[idx].flags;
        let plen = self.retx[idx].payload_len as usize;
        let ack = if (flags & TCP_ACK) != 0 {
            self.rcv_nxt
        } else {
            0
        };

        TcpSegment::build(
            self.local_ip,
            self.remote_ip,
            self.local_port,
            self.remote_port,
            seq,
            ack,
            flags,
            self.rcv_wnd,
            &self.retx[idx].payload[..plen],
            out,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_11_state_tcp_lifecycle_options_checksum_cwnd_and_rto() {
        let cip = [10, 0, 2, 15];
        let sip = [10, 0, 2, 2];
        let mut client = TcpConnection::new(cip, 45000, sip, 443, 1000);
        let mut server = TcpConnection::new(sip, 443, cip, 45000, 5000);

        assert_eq!(client.state, TcpState::Closed);
        server.listen();
        assert_eq!(server.state, TcpState::Listen);

        let mut b1 = [0u8; 1600];
        let mut b2 = [0u8; 1600];

        // 1. SYN with MSS + WSCALE options
        let n_syn = client.connect_syn(&mut b1).unwrap();
        assert_eq!(client.state, TcpState::SynSent);
        assert_eq!(n_syn, 28); // 20B hdr + 4B MSS + 4B NOP+WSCALE
        let parsed_syn = TcpSegment::parse(&b1[..n_syn]).unwrap();
        assert_eq!(parsed_syn.mss, Some(DEFAULT_MSS));
        assert_eq!(parsed_syn.wscale, Some(4));

        // Corrupt checksum MUST be rejected!
        let mut bad_syn = [0u8; 64];
        bad_syn[..n_syn].copy_from_slice(&b1[..n_syn]);
        bad_syn[16] ^= 0xFF;
        assert!(server.on_segment(&bad_syn[..n_syn], &mut b2).is_none());
        assert_eq!(server.state, TcpState::Listen);

        // 2. Valid SYN -> SynReceived + SYN-ACK
        let n_sa = server.on_segment(&b1[..n_syn], &mut b2).unwrap();
        assert_eq!(server.state, TcpState::SynReceived);
        assert_eq!(server.snd_wscale, 4);

        // 3. SYN-ACK -> Established + ACK
        let n_ack = client.on_segment(&b2[..n_sa], &mut b1).unwrap();
        assert_eq!(client.state, TcpState::Established);
        assert_eq!(client.retx_queue_len(), 0);
        assert!(server.on_segment(&b1[..n_ack], &mut b2).is_none());
        assert_eq!(server.state, TcpState::Established);

        // 4. Data transfer + out-of-order rejection + AIMD cwnd growth
        let init_cwnd = client.cwnd;
        let n_data = client.send_data(b"HELLO_TCP_9293", &mut b1).unwrap();
        assert_eq!(client.retx_queue_len(), 1);

        // Simulate RTO timeout BEFORE server ACKs -> poll_retransmit fires & collapses cwnd!
        assert!(client.poll_retransmit(500_000_000, &mut b2).is_none());
        let n_retx = client
            .poll_retransmit(INITIAL_RTO_NS + 1, &mut b2)
            .expect("RTO must trigger retransmission");
        assert_eq!(n_retx, n_data);
        assert_eq!(client.cwnd, DEFAULT_MSS as u32);
        assert!(client.ssthresh < 65535);
        assert!(client.rto_ns >= INITIAL_RTO_NS * 2);

        // Deliver retransmitted data to server -> server ACKs -> client retires retx & grows cwnd
        let n_dack = server.on_segment(&b2[..n_retx], &mut b1).unwrap();
        assert!(client.on_segment(&b1[..n_dack], &mut b2).is_none());
        assert_eq!(client.retx_queue_len(), 0);
        assert!(client.cwnd > DEFAULT_MSS as u32);
        assert!(init_cwnd >= DEFAULT_MSS as u32);

        // Out-of-order segment with wrong seq MUST NOT advance server.rcv_nxt!
        let expected_rcv = server.rcv_nxt;
        let bad_seq_len = TcpSegment::build(
            cip,
            sip,
            45000,
            443,
            client.snd_nxt.wrapping_add(100),
            client.rcv_nxt,
            TCP_PSH | TCP_ACK,
            65535,
            b"OOO",
            &mut b1,
        )
        .unwrap();
        let dup_ack_len = server.on_segment(&b1[..bad_seq_len], &mut b2).unwrap();
        assert_eq!(server.rcv_nxt, expected_rcv);
        assert_eq!(TcpSegment::parse(&b2[..dup_ack_len]).unwrap().ack, expected_rcv);

        // 5. Full active close (Established -> FinWait1 -> FinWait2 -> TimeWait -> Closed)
        //    and passive close (Established -> CloseWait -> LastAck -> Closed)!
        let n_fin1 = client.close(&mut b1).unwrap();
        assert_eq!(client.state, TcpState::FinWait1);
        let n_fin1_ack = server.on_segment(&b1[..n_fin1], &mut b2).unwrap();
        assert_eq!(server.state, TcpState::CloseWait);
        assert!(client.on_segment(&b2[..n_fin1_ack], &mut b1).is_none());
        assert_eq!(client.state, TcpState::FinWait2);

        let n_fin2 = server.close(&mut b2).unwrap();
        assert_eq!(server.state, TcpState::LastAck);
        let n_fin2_ack = client.on_segment(&b2[..n_fin2], &mut b1).unwrap();
        assert_eq!(client.state, TcpState::TimeWait);
        assert!(server.on_segment(&b1[..n_fin2_ack], &mut b2).is_none());
        assert_eq!(server.state, TcpState::Closed);

        // Expire TimeWait 2MSL timer -> Closed
        assert!(
            client
                .poll_retransmit(INITIAL_RTO_NS + TIME_WAIT_2MSL_NS + 100, &mut b1)
                .is_none()
        );
        assert_eq!(client.state, TcpState::Closed);
    }

    #[test]
    fn simultaneous_close_enters_closing_then_time_wait() {
        let cip = [10, 0, 2, 15];
        let sip = [10, 0, 2, 2];
        let mut a = TcpConnection::new(cip, 50001, sip, 50002, 100);
        let mut b = TcpConnection::new(sip, 50002, cip, 50001, 200);
        b.listen();
        let mut s1 = [0u8; 64];
        let mut s2 = [0u8; 64];
        let n = a.connect_syn(&mut s1).unwrap();
        let n = b.on_segment(&s1[..n], &mut s2).unwrap();
        let n = a.on_segment(&s2[..n], &mut s1).unwrap();
        let _ = b.on_segment(&s1[..n], &mut s2);
        assert_eq!(a.state, TcpState::Established);
        assert_eq!(b.state, TcpState::Established);

        // Both send FIN simultaneously before receiving the other's FIN
        let n_fa = a.close(&mut s1).unwrap();
        let n_fb = b.close(&mut s2).unwrap();
        assert_eq!(a.state, TcpState::FinWait1);
        assert_eq!(b.state, TcpState::FinWait1);

        let mut ack_a = [0u8; 64];
        let mut ack_b = [0u8; 64];
        let na = a.on_segment(&s2[..n_fb], &mut ack_a).unwrap();
        let nb = b.on_segment(&s1[..n_fa], &mut ack_b).unwrap();
        assert_eq!(a.state, TcpState::Closing);
        assert_eq!(b.state, TcpState::Closing);

        assert!(a.on_segment(&ack_b[..nb], &mut s1).is_none());
        assert!(b.on_segment(&ack_a[..na], &mut s2).is_none());
        assert_eq!(a.state, TcpState::TimeWait);
        assert_eq!(b.state, TcpState::TimeWait);
    }
}

//! TCP connection state struct, retransmission queue, RTT estimator, and AIMD congestion control.

use super::segment::{
    DEFAULT_MSS, DEFAULT_RCV_WND, INITIAL_RTO_NS, RETX_MAX_PAYLOAD, RETX_QUEUE_CAP, TcpState,
    TcpTimerConfig, seq_gt, seq_le,
};

#[derive(Clone, Copy)]
pub(super) struct RetxEntry {
    pub(super) active: bool,
    pub(super) seq: u32,
    pub(super) seq_len: u32,
    pub(super) flags: u8,
    pub(super) payload: [u8; RETX_MAX_PAYLOAD],
    pub(super) payload_len: u16,
    pub(super) sent_ns: u64,
    pub(super) retries: u8,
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
    pub(super) dup_acks: u8,
    pub(super) last_now_ns: u64,
    pub(super) time_wait_deadline_ns: u64,
    pub timer_cfg: TcpTimerConfig,
    pub(super) retx: [RetxEntry; RETX_QUEUE_CAP],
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
            timer_cfg: TcpTimerConfig::default_kernel(),
            retx: [const { RetxEntry::empty() }; RETX_QUEUE_CAP],
        }
    }

    pub fn set_timer_config(&mut self, cfg: TcpTimerConfig) {
        self.timer_cfg = cfg;
        let min_rto = cfg.min_rto_ns.max(1);
        let max_rto = cfg.max_rto_ns.max(min_rto);
        if self.srtt_ns == 0 {
            self.rto_ns = cfg.initial_rto_ns.clamp(min_rto, max_rto);
        } else {
            self.rto_ns = self.rto_ns.clamp(min_rto, max_rto);
        }
    }

    pub fn set_keepalive(&mut self, enabled: bool, idle_ns: u64) {
        self.timer_cfg.keepalive_enabled = enabled;
        if idle_ns > 0 {
            self.timer_cfg.keepalive_idle_ns = idle_ns;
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

    pub(super) fn enqueue_retx(&mut self, seq: u32, seq_len: u32, flags: u8, payload: &[u8]) {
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
        let min_rto = self.timer_cfg.min_rto_ns.max(1);
        let max_rto = self.timer_cfg.max_rto_ns.max(min_rto);
        self.rto_ns = (self.srtt_ns + 4 * self.rttvar_ns).clamp(min_rto, max_rto);
    }

    pub(super) fn process_ack_progress(&mut self, ack: u32, raw_window: u16) {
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
}

//! TCP retransmission (RTO) and `TimeWait` 2MSL timer polling.

use super::congestion::TcpConnection;
use super::segment::{TCP_ACK, TcpSegment, TcpState, seq_lt};

impl TcpConnection {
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
        if self.retx[idx].retries >= self.timer_cfg.max_retx_retries.max(1) {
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
        let min_rto = self.timer_cfg.min_rto_ns.max(1);
        let max_rto = self.timer_cfg.max_rto_ns.max(min_rto);
        self.rto_ns = self.rto_ns.saturating_mul(2).min(max_rto);
        let _ = min_rto;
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

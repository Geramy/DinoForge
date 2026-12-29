//! TCP Established/Closing data flow, ACK/window helpers, and outbound payload framing.

use super::congestion::TcpConnection;
use super::segment::{
    RETX_MAX_PAYLOAD, TCP_ACK, TCP_FIN, TCP_PSH, TcpSegment, TcpState, verify_tcp_checksum,
};

impl TcpConnection {
    pub fn verify_incoming_checksum(&self, raw: &[u8]) -> bool {
        self.remote_ip == [0; 4] || verify_tcp_checksum(self.remote_ip, self.local_ip, raw)
    }

    pub fn process_ack_only(&mut self, ack: u32, raw_window: u16) {
        self.process_ack_progress(ack, raw_window);
    }

    pub fn build_pure_ack(&self, out: &mut [u8]) -> Option<usize> {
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
            out,
        )
    }

    pub(super) fn on_established_or_closing_segment(
        &mut self,
        seg: &TcpSegment,
        payload: &[u8],
        reply_out: &mut [u8],
    ) -> Option<usize> {
        match self.state {
            TcpState::Established => {
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                }

                let has_data = !payload.is_empty();
                let has_fin = (seg.flags & TCP_FIN) != 0;

                if (has_data || has_fin) && seg.seq != self.rcv_nxt {
                    return self.build_pure_ack(reply_out);
                }

                if has_data {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                }
                if has_fin {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    self.state = TcpState::CloseWait;
                }
                if has_data || has_fin {
                    return self.build_pure_ack(reply_out);
                }
                None
            }

            TcpState::FinWait1 => {
                let mut fin_acked = false;
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                    fin_acked = self.snd_una == self.snd_nxt;
                }
                let has_data = !payload.is_empty();
                let has_fin = (seg.flags & TCP_FIN) != 0;
                if (has_data || has_fin) && seg.seq != self.rcv_nxt {
                    return self.build_pure_ack(reply_out);
                }
                let mut need_ack = false;
                if has_data {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                    need_ack = true;
                }
                if has_fin {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    need_ack = true;
                    if fin_acked {
                        self.state = TcpState::TimeWait;
                        self.time_wait_deadline_ns =
                            self.last_now_ns.saturating_add(self.timer_cfg.time_wait_2msl_ns);
                    } else {
                        self.state = TcpState::Closing;
                    }
                } else if fin_acked {
                    self.state = TcpState::FinWait2;
                }

                if need_ack {
                    self.build_pure_ack(reply_out)
                } else {
                    None
                }
            }

            TcpState::FinWait2 => {
                if (seg.flags & TCP_ACK) != 0 {
                    self.process_ack_progress(seg.ack, seg.window);
                }
                let has_data = !payload.is_empty();
                let has_fin = (seg.flags & TCP_FIN) != 0;
                if (has_data || has_fin) && seg.seq != self.rcv_nxt {
                    return self.build_pure_ack(reply_out);
                }
                let mut need_ack = false;
                if has_data {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                    need_ack = true;
                }
                if has_fin {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    self.state = TcpState::TimeWait;
                    self.time_wait_deadline_ns =
                        self.last_now_ns.saturating_add(self.timer_cfg.time_wait_2msl_ns);
                    need_ack = true;
                }
                if need_ack {
                    self.build_pure_ack(reply_out)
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
                            self.last_now_ns.saturating_add(self.timer_cfg.time_wait_2msl_ns);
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
                        self.last_now_ns.saturating_add(self.timer_cfg.time_wait_2msl_ns);
                    return self.build_pure_ack(reply_out);
                }
                None
            }

            _ => None,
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
}

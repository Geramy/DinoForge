//! TCP active/passive connection handshake, active close, and segment dispatch.

use super::congestion::TcpConnection;
use super::segment::{
    DEFAULT_MSS, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TcpSegment, TcpState, seq_ge, seq_lt,
    verify_tcp_checksum,
};

impl TcpConnection {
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

    pub fn accept_fin_in_order(&mut self) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        match self.state {
            TcpState::Established => self.state = TcpState::CloseWait,
            TcpState::FinWait1 => {
                if self.snd_una == self.snd_nxt {
                    self.state = TcpState::TimeWait;
                    self.time_wait_deadline_ns =
                        self.last_now_ns.saturating_add(self.timer_cfg.time_wait_2msl_ns);
                } else {
                    self.state = TcpState::Closing;
                }
            }
            TcpState::FinWait2 => {
                self.state = TcpState::TimeWait;
                self.time_wait_deadline_ns =
                    self.last_now_ns.saturating_add(self.timer_cfg.time_wait_2msl_ns);
            }
            _ => {}
        }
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
                    let eff_wnd = ((self.rcv_wnd as u32) << (self.rcv_wscale as u32)).max(1);
                    seg.seq == self.rcv_nxt
                        || seq_ge(seg.seq, self.rcv_nxt)
                            && seq_lt(seg.seq, self.rcv_nxt.wrapping_add(eff_wnd))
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
            TcpState::Listen => self.on_listen_segment(&seg, reply_out),
            TcpState::SynSent => self.on_syn_sent_segment(&seg, reply_out),
            TcpState::SynReceived => {
                if (seg.flags & TCP_ACK) != 0 && seg.ack == self.snd_nxt {
                    self.process_ack_progress(seg.ack, seg.window);
                    self.state = TcpState::Established;
                }
                None
            }
            _ => self.on_established_or_closing_segment(&seg, payload, reply_out),
        }
    }

    fn on_listen_segment(&mut self, seg: &TcpSegment, reply_out: &mut [u8]) -> Option<usize> {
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

    fn on_syn_sent_segment(&mut self, seg: &TcpSegment, reply_out: &mut [u8]) -> Option<usize> {
        if (seg.flags & TCP_ACK) != 0 && seg.ack != self.snd_nxt {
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
}

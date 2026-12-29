//! Per-socket TCP segment ingestion, flow control, and bounded out-of-order reassembly.

use super::config::{SocketProto, WINDOW_LOW_WATER_BYTES};
use super::slot::{OooSegment, SocketSlot};
use crate::tcp_udp::{TCP_ACK, TCP_FIN, TCP_RST, TcpSegment, TcpState, seq_gt, seq_le};

impl SocketSlot {
    /// Processes an incoming TCP segment through the wrapped `TcpConnection`, enforcing strict
    /// RX ring capacity before advancing `rcv_nxt`/consuming `FIN`, reassembling bounded OOO
    /// segments, and advertising live `rcv_wnd`.
    pub fn on_tcp_segment(&mut self, raw: &[u8], reply_out: &mut [u8]) -> Option<usize> {
        if !self.in_use || self.proto != SocketProto::Tcp {
            return None;
        }
        self.sync_rcv_wnd();
        let seg = TcpSegment::parse(raw)?;
        let prev_state = self.conn.state;
        let expected_seq = self.conn.rcv_nxt;
        let payload = &raw[seg.payload_off..];
        let has_fin = (seg.flags & TCP_FIN) != 0;

        if matches!(
            prev_state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        ) && (seg.flags & TCP_RST) == 0
        {
            if !self.conn.verify_incoming_checksum(raw) {
                return None;
            }
            let rx_free = self.rx_free();

            // Never ACK/drop incoming payload or consume FIN when RX buffer lacks space!
            if !payload.is_empty() && seg.seq == expected_seq && rx_free < payload.len() {
                if (seg.flags & TCP_ACK) != 0 {
                    self.conn.process_ack_only(seg.ack, seg.window);
                    self.tx_retries = 0;
                }
                self.sync_rcv_wnd();
                self.window_update_needed = true;
                return self.conn.build_pure_ack(reply_out);
            }

            // Out-of-order future segment within free RX space -> cache in bounded OOO queue & dup-ACK.
            if (!payload.is_empty() || has_fin) && seq_gt(seg.seq, expected_seq) {
                if (seg.flags & TCP_ACK) != 0 {
                    self.conn.process_ack_only(seg.ack, seg.window);
                    self.tx_retries = 0;
                }
                let offset = seg.seq.wrapping_sub(expected_seq) as usize;
                let end_offset = offset.saturating_add(payload.len());
                if end_offset <= rx_free
                    && self.ooo.len() < self.ooo_limit
                    && !self.ooo.iter().any(|o| o.seq == seg.seq)
                {
                    self.ooo.push(OooSegment {
                        seq: seg.seq,
                        data: payload.to_vec(),
                        fin: has_fin,
                    });
                }
                self.sync_rcv_wnd();
                if rx_free < WINDOW_LOW_WATER_BYTES {
                    self.window_update_needed = true;
                }
                return self.conn.build_pure_ack(reply_out);
            }

            // Pre-adjust advertised window to reflect post-push free capacity in this segment's ACK.
            if !payload.is_empty() && seg.seq == expected_seq {
                self.conn.rcv_wnd = self.compute_rcv_wnd(rx_free - payload.len());
            }
        }

        let mut reply = self.conn.on_segment(raw, reply_out);
        if (prev_state == TcpState::Established
            || prev_state == TcpState::FinWait1
            || prev_state == TcpState::FinWait2)
            && !payload.is_empty()
            && seg.seq == expected_seq
            && self.conn.rcv_nxt != expected_seq
        {
            self.push_rx(payload);
        }

        if matches!(
            self.conn.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        ) && self.conn.rcv_nxt != expected_seq
            && !self.ooo.is_empty()
        {
            if let Some(ack_len) = self.drain_contiguous_ooo(reply_out) {
                reply = Some(ack_len);
            }
        }

        self.sync_rcv_wnd();
        if matches!(
            self.conn.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        ) && self.rx_free() < WINDOW_LOW_WATER_BYTES
        {
            self.window_update_needed = true;
        }

        if self.conn.state != prev_state || (seg.flags & TCP_ACK) != 0 {
            self.tx_retries = 0;
        }
        if prev_state != TcpState::Closed && self.conn.state == TcpState::Closed && reply.is_none() {
            if (seg.flags & TCP_RST) != 0 {
                self.error_flag = true;
                if self.so_error == 0 {
                    self.so_error = -104;
                }
            }
        }
        reply
    }

    fn drain_contiguous_ooo(&mut self, reply_out: &mut [u8]) -> Option<usize> {
        let mut drained_ooo = false;
        loop {
            let cur_nxt = self.conn.rcv_nxt;
            let mut matched_idx = None;
            for (i, o) in self.ooo.iter().enumerate() {
                let o_end = o.seq.wrapping_add(o.data.len() as u32);
                if o.seq == cur_nxt || (seq_le(o.seq, cur_nxt) && seq_gt(o_end, cur_nxt)) {
                    matched_idx = Some(i);
                    break;
                }
                if seq_le(o_end, cur_nxt) && !o.fin {
                    matched_idx = Some(i);
                    break;
                }
            }
            let i = matched_idx?;
            let o_seq = self.ooo[i].seq;
            let o_end = o_seq.wrapping_add(self.ooo[i].data.len() as u32);
            if seq_le(o_end, cur_nxt) && !self.ooo[i].fin {
                self.ooo.swap_remove(i);
                continue;
            }
            let skip = cur_nxt.wrapping_sub(o_seq) as usize;
            let rem_len = self.ooo[i].data.len().saturating_sub(skip);
            if rem_len > self.rx_free() {
                break;
            }
            let ooo_seg = self.ooo.swap_remove(i);
            if rem_len > 0 {
                self.push_rx(&ooo_seg.data[skip..]);
                self.conn.rcv_nxt = self.conn.rcv_nxt.wrapping_add(rem_len as u32);
                drained_ooo = true;
            }
            if ooo_seg.fin {
                self.conn.accept_fin_in_order();
                drained_ooo = true;
                break;
            }
        }
        if drained_ooo {
            self.sync_rcv_wnd();
            self.conn.build_pure_ack(reply_out)
        } else {
            None
        }
    }
}

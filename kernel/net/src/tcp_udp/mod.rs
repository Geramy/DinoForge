//! UDP datagram helpers and full RFC 793/9293 11-state TCP state machine with:
//! - Strict wrapping sequence-number & ACK validation
//! - Incoming TCP checksum verification
//! - MSS & Window Scale (WSCALE) option encoding/parsing
//! - Sliding window & AIMD congestion control (`cwnd`, `ssthresh`, fast retransmit)
//! - Retransmission queue & Jacobson/Karels RTO timer (`poll_retransmit(now_ns, out)`)
//! - Active `close()` sending FIN through `FinWait1 -> FinWait2 -> TimeWait -> Closed`

mod congestion;
mod data_flow;
mod handshake;
mod segment;
mod timer;

pub use congestion::TcpConnection;
pub use segment::{
    DEFAULT_KEEPALIVE_IDLE_NS, DEFAULT_MSS, DEFAULT_RCV_WND, INITIAL_RTO_NS, MAX_RETX_RETRIES,
    MAX_RTO_NS, MIN_RTO_NS, RETX_MAX_PAYLOAD, RETX_QUEUE_CAP, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST,
    TCP_SYN, TIME_WAIT_2MSL_NS, TcpSegment, TcpState, TcpTimerConfig, build_udp, seq_ge, seq_gt,
    seq_le, seq_lt, verify_tcp_checksum, verify_udp_checksum,
};

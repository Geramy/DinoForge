//! Socket slab sizing limits, POSIX poll flags, protocol tags, and NIC pump statistics.

use crate::tcp_udp::TcpTimerConfig;

pub const MAX_SOCKETS: usize = 128;
pub const SOCKET_RX_BUF_SIZE: usize = 512 * 1024;
pub const SOCKET_TX_BUF_SIZE: usize = 65_536;
pub const MAX_TX_RETRIES: u8 = 5;
pub const DEFAULT_RX_BATCH_LIMIT: usize = 1024;
pub(super) const MAX_OOO_SEGMENTS: usize = 8;
pub(super) const WINDOW_LOW_WATER_BYTES: usize = 8_192;
pub(super) const WINDOW_UPDATE_REOPEN_BYTES: usize = 16_384;

/// Dynamic network slab & socket sizing parameters driven by live `SysConfigBlob`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetSlabLimits {
    pub max_sockets: usize,
    pub rx_buf_size: usize,
    pub tx_buf_size: usize,
    pub rx_batch_limit: usize,
    pub ooo_seg_limit: usize,
    pub udp_rx_buf_size: usize,
    pub tcp_ecn_enabled: bool,
    pub timer_cfg: TcpTimerConfig,
}

impl NetSlabLimits {
    pub const fn default_kernel() -> Self {
        Self {
            max_sockets: MAX_SOCKETS,
            rx_buf_size: SOCKET_RX_BUF_SIZE,
            tx_buf_size: SOCKET_TX_BUF_SIZE,
            rx_batch_limit: DEFAULT_RX_BATCH_LIMIT,
            ooo_seg_limit: MAX_OOO_SEGMENTS,
            udp_rx_buf_size: SOCKET_RX_BUF_SIZE,
            tcp_ecn_enabled: false,
            timer_cfg: TcpTimerConfig::default_kernel(),
        }
    }
}

impl Default for NetSlabLimits {
    fn default() -> Self {
        Self::default_kernel()
    }
}

/// POSIX-compatible `poll()` event bitmask flags.
pub const POLLIN: u16 = 0x0001;
pub const POLLOUT: u16 = 0x0004;
pub const POLLERR: u16 = 0x0008;
pub const POLLHUP: u16 = 0x0010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DriveStats {
    pub rx_frames: u32,
    pub tx_frames: u32,
    pub arp_replies: u32,
    pub icmp_replies: u32,
    pub tcp_segments: u32,
    pub udp_datagrams: u32,
    pub retransmits: u32,
}

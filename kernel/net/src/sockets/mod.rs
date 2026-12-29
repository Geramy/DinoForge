//! Heap-allocated 128-slot TCP/UDP socket table with lazy per-socket 512 KiB RX + 64 KiB TX
//! ring buffers, live RFC 793/7323 flow control (`rcv_wnd` + window-update ACKs), bounded OOO
//! segment reassembly, POSIX-like `bind`/`listen`/`accept`/`connect_syn`/`poll_events`,
//! non-blocking mode, and live `drive_nic` pump.

mod config;
mod pump;
mod slot;
mod slot_tcp;
mod table;

pub use config::{
    DEFAULT_RX_BATCH_LIMIT, DriveStats, MAX_SOCKETS, MAX_TX_RETRIES, NetSlabLimits, POLLERR,
    POLLHUP, POLLIN, POLLOUT, SOCKET_RX_BUF_SIZE, SOCKET_TX_BUF_SIZE, SocketProto,
};
pub use slot::SocketSlot;
pub use table::SocketTable;
